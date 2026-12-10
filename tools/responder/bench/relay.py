"""A cuttable loopback TCP relay (design 3.1).

Node A reaches node B through this relay.  ``cut`` closes the listener and every
live connection, so A's daemon sees a refused connection and queues; ``restore``
rebinds the same port.  No external tool (socat, nc) is required, and the relay
records byte counts per direction and every cut/restore event so A7's "three
processed once, no loss/duplicate" has an artifact.
"""
import json
import socket
import threading
import time


class Relay:
    def __init__(self, listen, target, log_path=None):
        self.listen = listen              # ("127.0.0.1", port)
        self.target = target              # ("127.0.0.1", port)
        self.log_path = log_path
        self._listener = None
        self._accept_thread = None
        self._lock = threading.Lock()
        self._conns = set()
        self._running = False
        self._cutting = False
        self.bytes = {"up": 0, "down": 0}
        self.events = []
        self._log("created", listen=listen, target=target)

    # -- lifecycle ---------------------------------------------------------

    def start(self):
        with self._lock:
            self._bind_locked()
            self._running = True
            self._accept_thread = threading.Thread(target=self._accept_loop,
                                                  name="bench-relay", daemon=True)
            self._accept_thread.start()
        self._log("started", listen=self.listen, target=self.target)
        return self

    def _bind_locked(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(self.listen)
        sock.listen(64)
        sock.settimeout(0.2)
        self._listener = sock

    def _accept_loop(self):
        while self._running:
            listener = self._listener
            if listener is None:
                time.sleep(0.02)
                continue
            try:
                client, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if self._cutting:
                _close(client)
                continue
            try:
                upstream = socket.create_connection(self.target, timeout=2)
            except OSError:
                _close(client)
                continue
            with self._lock:
                self._conns.add(client)
                self._conns.add(upstream)
            self._pump_pair(client, upstream)

    def _pump_pair(self, client, upstream):
        threading.Thread(target=self._pump, args=(client, upstream, "up"),
                         daemon=True).start()
        threading.Thread(target=self._pump, args=(upstream, client, "down"),
                         daemon=True).start()

    def _pump(self, source, sink, direction):
        try:
            while self._running and not self._cutting:
                data = source.recv(65536)
                if not data:
                    break
                sink.sendall(data)
                with self._lock:
                    self.bytes[direction] += len(data)
        except OSError:
            pass
        finally:
            _close(source)
            _close(sink)

    def cut(self):
        """Stop accepting and drop every live connection."""
        with self._lock:
            if self._cutting:
                return
            self._cutting = True
            listener, self._listener = self._listener, None
            conns = list(self._conns)
            self._conns.clear()
        if listener is not None:
            _close(listener)
        for conn in conns:
            _close(conn)
        self._log("cut")

    def restore(self):
        """Rebind the listener on the same port after a cut."""
        with self._lock:
            if not self._cutting:
                return
            for _ in range(100):
                try:
                    self._bind_locked()
                    self._cutting = False
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                raise OSError("relay could not rebind %s" % (self.listen,))
        self._log("restored")

    def stop(self):
        with self._lock:
            self._running = False
            listener, self._listener = self._listener, None
            conns = list(self._conns)
            self._conns.clear()
        if listener is not None:
            _close(listener)
        for conn in conns:
            _close(conn)
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2)
        self._log("stopped", bytes=dict(self.bytes))

    @property
    def alive(self):
        return self._listener is not None and not self._cutting

    # -- evidence ----------------------------------------------------------

    def _log(self, event, **fields):
        entry = {"event": "relay." + event, "ts": round(time.time(), 3)}
        entry.update(fields)
        self.events.append(entry)
        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as out:
                out.write(json.dumps(entry, sort_keys=True) + "\n")


def _close(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass
