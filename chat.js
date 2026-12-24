const socketIO = require('socket.io');
const mongoose = require('mongoose');
const Chat = require('./models/Chat');
const User = require('./models/User');

const MAX_MESSAGE_LENGTH = 2000;
const room = (userId) => `user:${userId}`;

function initializeChat(server, sessionMiddleware) {
  const io = socketIO(server, {
    cors: {
      origin: '*',
      methods: ['GET', 'POST']
    }
  });

  // Share the Express session so the socket knows who is logged in.
  if (sessionMiddleware) {
    io.engine.use(sessionMiddleware);
  }

  io.use(async (socket, next) => {
    const { session } = socket.request;
    const userId = session && session.passport && session.passport.user;
    if (!userId) {
      return next(new Error('not authenticated'));
    }
    try {
      const user = await User.findById(userId).select('profile email');
      if (!user) {
        return next(new Error('user not found'));
      }
      socket.userId = String(user._id);
      socket.user = user;
      next();
    } catch (error) {
      return next(new Error('authentication failed'));
    }
  });

  const isOnline = (userId) => {
    const sockets = io.sockets.adapter.rooms.get(room(userId));
    return Boolean(sockets && sockets.size);
  };

  io.on('connection', (socket) => {
    const { userId } = socket;
    const wasOnline = isOnline(userId);
    socket.join(room(userId));
    if (!wasOnline) socket.broadcast.emit('presence', { userId, online: true });

    socket.on('presence:query', (ids, reply) => {
      if (!Array.isArray(ids) || typeof reply !== 'function') return;
      const status = {};
      ids.slice(0, 200).forEach((id) => { status[String(id)] = isOnline(String(id)); });
      reply(status);
    });

    socket.on('typing', (data) => {
      if (!data || !mongoose.isValidObjectId(data.to)) return;
      io.to(room(data.to)).emit('typing', { from: userId, typing: Boolean(data.typing) });
    });

    socket.on('private message', async (data, ack) => {
      const reply = typeof ack === 'function' ? ack : () => {};
      try {
        const content = data && typeof data.content === 'string' ? data.content.trim() : '';
        const to = data && String(data.to || '');

        if (!content || !to) {
          throw new Error('Message content and recipient are required');
        }
        if (!mongoose.isValidObjectId(to) || to === userId) {
          throw new Error('Invalid recipient');
        }
        if (content.length > MAX_MESSAGE_LENGTH) {
          throw new Error(`Messages can be up to ${MAX_MESSAGE_LENGTH} characters`);
        }

        const chat = await new Chat({
          sender: userId,
          receiver: to,
          message: content,
          read: false
        }).save();

        const payload = {
          content: chat.message,
          from: String(chat.sender),
          to: String(chat.receiver),
          createdAt: chat.createdAt
        };
        io.to(room(to)).emit('private message', payload);
        // keep the sender's other tabs in sync
        socket.to(room(userId)).emit('private message:sent', payload);
        reply({ ok: true, createdAt: chat.createdAt });
      } catch (error) {
        console.error('Error in private message:', error.message);
        socket.emit('chat error', { message: error.message });
        reply({ ok: false, error: error.message });
      }
    });

    socket.on('disconnect', () => {
      if (!isOnline(userId)) socket.broadcast.emit('presence', { userId, online: false });
    });
  });

  return io;
}

module.exports = { initializeChat };
