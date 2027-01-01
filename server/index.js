import express from 'express';
import dotenv from 'dotenv';
import cors from 'cors';
import mongoose from 'mongoose';
import jwt from 'jsonwebtoken';
import { createServer } from 'http';
import { Server } from 'socket.io';

import User from './models/User.js';
import Project from './models/Project.js';
import Task from './models/Task.js';
import Contribution from './models/Contribution.js';
import Message from './models/Message.js';

import authRoutes from './routes/auth.js';
import projectRoutes from './routes/projects.js';
import taskRoutes from './routes/tasks.js';
import contributionRoutes from './routes/contributions.js';

// Load environment variables
dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;
const httpServer = createServer(app);

const io = new Server(httpServer, {
  cors: {
    origin: process.env.CLIENT_URL || 'http://localhost:5173',
    methods: ['GET', 'POST'],
    credentials: true,
  },
});

app.use(cors());
app.use(express.json());

// Authenticate Socket.IO connections with the same JWT used by the REST API.
io.use(async (socket, next) => {
  const token = socket.handshake.auth?.token;

  if (typeof token !== 'string' || !token.trim()) {
    return next(new Error('Authentication required'));
  }

  if (!process.env.JWT_SECRET) {
    return next(new Error('Server authentication is not configured'));
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET, {
      algorithms: ['HS256'],
    });

    if (
      typeof decoded !== 'object' ||
      !decoded.id ||
      !/^[a-f\d]{24}$/i.test(String(decoded.id))
    ) {
      return next(new Error('Invalid authentication'));
    }

    const user = await User.findById(decoded.id).select('_id role');

    if (!user) {
      return next(new Error('Invalid authentication'));
    }

    socket.data.user = {
      id: user._id.toString(),
      role: user.role,
    };
    socket.data.joinedProjects = new Set();

    return next();
  } catch (err) {
    return next(new Error('Invalid authentication'));
  }
});

// A project chat is available only to its owner and volunteers who have
// claimed a task or submitted a contribution for that project.
const canAccessProjectChat = async (user, projectId) => {
  const project = await Project.findById(projectId).select('createdBy');

  if (!project) {
    return false;
  }

  if (project.createdBy.toString() === user.id) {
    return true;
  }

  if (user.role !== 'volunteer') {
    return false;
  }

  const [hasClaimedTask, hasContribution] = await Promise.all([
    Task.exists({ project: projectId, claimedBy: user.id }),
    Contribution.exists({ project: projectId, volunteer: user.id }),
  ]);

  return Boolean(hasClaimedTask || hasContribution);
};

const normalizeProjectId = (value) => {
  if (typeof value !== 'string' || !/^[a-f\d]{24}$/i.test(value)) {
    return null;
  }

  return value.toLowerCase();
};

const reportChatError = (socket, callback, message) => {
  socket.emit('chat_error', { message });

  if (typeof callback === 'function') {
    callback({ success: false, message });
  }
};

// MongoDB Connection
const connectDB = async () => {
  try {
    await mongoose.connect(process.env.MONGO_URI || 'mongodb://localhost:27017/collab-for-cause');
    console.log('MongoDB Connected');
  } catch (err) {
    console.error('MongoDB Connection Error:', err.message);
    process.exit(1);
  }
};

// REST API routes
app.use('/api/auth', authRoutes);
app.use('/api/projects', projectRoutes);
app.use('/api/tasks', taskRoutes);
app.use('/api/contributions', contributionRoutes);

app.get('/', (req, res) => {
  res.json({ message: 'API is running' });
});

// Socket.IO Connection
io.on('connection', (socket) => {
  console.log('Authenticated client connected');

  // Join a project chat only after checking project membership.
  socket.on('join_project', async (projectId, callback) => {
    const normalizedProjectId = normalizeProjectId(projectId);

    if (!normalizedProjectId) {
      return reportChatError(socket, callback, 'A valid project ID is required');
    }

    try {
      const canJoin = await canAccessProjectChat(socket.data.user, normalizedProjectId);

      if (!canJoin) {
        return reportChatError(socket, callback, 'You are not a member of this project');
      }

      await socket.join(normalizedProjectId);
      socket.data.joinedProjects.add(normalizedProjectId);

      if (typeof callback === 'function') {
        callback({ success: true, projectId: normalizedProjectId });
      }
    } catch (err) {
      console.error('Error joining project chat:', err.message);
      reportChatError(socket, callback, 'Unable to join this project chat');
    }
  });

  // A socket may leave only rooms it previously joined.
  socket.on('leave_project', async (projectId, callback) => {
    const normalizedProjectId = normalizeProjectId(projectId);

    if (normalizedProjectId && socket.data.joinedProjects.has(normalizedProjectId)) {
      await socket.leave(normalizedProjectId);
      socket.data.joinedProjects.delete(normalizedProjectId);
    }

    if (typeof callback === 'function') {
      callback({ success: true });
    }
  });

  // Persist messages and derive the sender from the authenticated socket.
  socket.on('send_message', async (messageData, callback) => {
    if (!messageData || typeof messageData !== 'object' || Array.isArray(messageData)) {
      return reportChatError(socket, callback, 'A valid message is required');
    }

    const projectId = normalizeProjectId(messageData.project);
    const content = typeof messageData.content === 'string' ? messageData.content.trim() : '';

    if (!projectId || !content || content.length > 2000) {
      return reportChatError(socket, callback, 'Messages must contain 1–2000 characters and a valid project ID');
    }

    if (!socket.data.joinedProjects.has(projectId)) {
      return reportChatError(socket, callback, 'Join the project chat before sending a message');
    }

    try {
      // Re-check membership so revoked project access cannot keep sending messages.
      const canSend = await canAccessProjectChat(socket.data.user, projectId);

      if (!canSend) {
        await socket.leave(projectId);
        socket.data.joinedProjects.delete(projectId);
        return reportChatError(socket, callback, 'You are not a member of this project');
      }

      const message = await Message.create({
        project: projectId,
        sender: socket.data.user.id,
        content,
      });
      const savedMessage = await Message.findById(message._id).populate('sender', 'name avatar');

      io.to(projectId).emit('receive_message', savedMessage);

      if (typeof callback === 'function') {
        callback({ success: true, data: savedMessage });
      }
    } catch (err) {
      console.error('Error sending project chat message:', err.message);
      reportChatError(socket, callback, 'Unable to send message');
    }
  });

  socket.on('disconnect', () => {
    console.log('Authenticated client disconnected');
  });
});

// Start server
const startServer = async () => {
  try {
    if (!process.env.JWT_SECRET) {
      throw new Error('JWT_SECRET environment variable is required');
    }

    await connectDB();
    httpServer.listen(PORT, () => {
      console.log(\`Server running on port \${PORT}\`);
    });
  } catch (err) {
    console.error('Server startup error:', err.message);
    process.exit(1);
  }
};

startServer();
