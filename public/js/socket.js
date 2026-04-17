/**
 * Socket.IO Client — manages real-time server connection
 */
const SocketManager = (() => {
  let socket = null;
  const listeners = {};

  function connect() {
    socket = io(window.location.origin, {
      reconnection: true,
      reconnectionAttempts: Infinity,
      reconnectionDelay: 1000,
      reconnectionDelayMax: 5000,
    });

    socket.on('connect', () => {
      console.log('[Socket] Connected:', socket.id);
      updateConnectionStatus('connected', 'Live');
    });

    socket.on('disconnect', (reason) => {
      console.log('[Socket] Disconnected:', reason);
      updateConnectionStatus('disconnected', 'Disconnected');
    });

    socket.on('reconnect_attempt', (attempt) => {
      updateConnectionStatus('', `Reconnecting (${attempt})...`);
    });

    // Register all event listeners
    const events = ['new_query', 'new_threat', 'new_alert', 'stats_update', 'collector_status'];
    events.forEach(event => {
      socket.on(event, (data) => {
        if (listeners[event]) {
          listeners[event].forEach(cb => cb(data));
        }
      });
    });

    return socket;
  }

  function on(event, callback) {
    if (!listeners[event]) listeners[event] = [];
    listeners[event].push(callback);
  }

  function updateConnectionStatus(state, text) {
    const el = document.getElementById('connection-status');
    if (el) {
      el.className = 'connection-status ' + state;
      el.querySelector('.status-text').textContent = text;
    }
  }

  return { connect, on };
})();
