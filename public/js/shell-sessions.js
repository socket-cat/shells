/**
 * @author Carles Ortega Ragull <ragull@socket.cat> (https://socket.cat)
 * @copyright (c) 2026 Carles Ortega Ragull (ragull, socat, carles)
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

// ── Shell Session Management ──
// Documented exception (internal standards): 1,900+ lines, above the 500 soft budget.
// The remaining concern is one strongly-connected core (WS lifecycle +
// dispatch + mount + navigation + lifecycle) whose pieces pass raw session
// state between them; further splitting along those seams needs an internal
// event/callback layer first.

function hexToUint8Array(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
  }
  return bytes;
}

const SERVER_FINGERPRINT_KEY = 'shells-server-fingerprint';

function getStoredFingerprint() {
  try { return localStorage.getItem(SERVER_FINGERPRINT_KEY); } catch (e) { return null; }
}

function setStoredFingerprint(fp) {
  try { localStorage.setItem(SERVER_FINGERPRINT_KEY, fp); } catch (e) {}
}

function formatFingerprintForDisplay(fp) {
  const groups = fp.split(':');
  const lines = [];
  for (let i = 0; i < groups.length; i += 6) {
    lines.push(groups.slice(i, i + 6).join(':'));
  }
  return lines.join('\n');
}

function createFingerprintDialogBody(text) {
  const el = document.createElement('div');
  el.style.whiteSpace = 'pre-wrap';
  el.style.fontFamily = 'monospace';
  el.style.fontSize = '13px';
  el.textContent = text;
  return el;
}

let lockPending = false;

async function resolveSecretHash(saltHex) {
  const cachedHash = localStorage.getItem('shells-e2e-secret-hash');
  const cachedSalt = localStorage.getItem('shells-e2e-secret-salt');

  if (cachedHash && cachedSalt === saltHex) {
    return hexToUint8Array(cachedHash).buffer;
  }

  const loadScreen = document.getElementById('load-screen');
  if (loadScreen) loadScreen.style.display = 'none';

  let rawSecret = await TuiDialog.prompt('Enter E2E Secret', {
    size: 'narrow',
    inputType: 'password',
    placeholder: 'Shared secret',
    description: 'Enter the E2E secret provided by the server administrator.'
  });

  if (loadScreen) loadScreen.style.display = '';

  if (!rawSecret || rawSecret.trim().length === 0) {
    if (loadScreen) loadScreen.style.display = 'none';
    rawSecret = await TuiDialog.prompt('Enter E2E Secret', {
      size: 'narrow',
      inputType: 'password',
      placeholder: 'Shared secret',
      description: 'A secret is required. Please try again.'
    });
    if (loadScreen) loadScreen.style.display = '';
    if (!rawSecret || rawSecret.trim().length === 0) {
      window.ShellSessions._secretCancelled = true;
      return null;
    }
  }

  const saltBytes = hexToUint8Array(saltHex);
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(rawSecret),
    'PBKDF2',
    false,
    ['deriveBits']
  );

  const hashBuf = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', iterations: 600000, salt: saltBytes },
    keyMaterial,
    256
  );

  const hashU8 = new Uint8Array(hashBuf);
  let hex = '';
  for (let i = 0; i < hashU8.length; i++) {
    hex += hashU8[i].toString(16).padStart(2, '0');
  }

  if (!lockPending) {
    localStorage.setItem('shells-e2e-secret-hash', hex);
    localStorage.setItem('shells-e2e-secret-salt', saltHex);
  }

  return hashBuf;
}

// A lock requested in any tab forces every other tab of this app to reload to
// the secret prompt (localStorage is shared per origin).
window.addEventListener('storage', (e) => {
  if (e.key === 'shells-lock-req') location.reload();
});

// A frozen tab restored from the back/forward cache must not bypass a lock:
// frozen pages do not receive storage events, so re-authenticate whenever a
// lock was requested at any point after the page was loaded.
window.addEventListener('pageshow', (e) => {
  if (e.persisted && localStorage.getItem('shells-lock-req')) location.reload();
});

// ── Autolock on idle (local only, 0 = off) ──
// Only user input resets the idle clock; terminal output (e.g. a running
// htop) does not, so the user can walk away while a long task runs.
(function() {
  let lastActivity = Date.now();
  const EVENTS = ['keydown', 'mousedown', 'touchstart', 'wheel'];
  const onActivity = () => { lastActivity = Date.now(); };
  // Capture phase: xterm registers its key handler with stopPropagation, so
  // bubble-phase listeners never see terminal keystrokes. Capture fires first.
  // NOTE: 'scroll' is intentionally excluded — the terminal viewport fires
  // native scroll events on every output flow, which would reset the idle
  // clock and prevent locking. User scroll intent is covered by wheel,
  // mousedown and touchstart.
  EVENTS.forEach((t) => document.addEventListener(t, onActivity, { passive: true, capture: true }));

  const idleMinutes = () => window.ShellSessions.getAutolockMin();

  const maybeLock = () => {
    // Only once connected/authenticated: avoids a reload loop at the secret
    // prompt or during a reconnect backoff (which can exceed the threshold
    // with no input).
    if (window.ShellSessions && !window.ShellSessions._wsReady) return;
    // Only the focused window may autolock: with two visible windows of the
    // same origin, the idle one must not lock the window the user is using
    // (and thereby all tabs via the shells-lock-req storage signal). Being
    // away still counts: on regaining focus the stale clock locks within one
    // interval tick.
    if (document.visibilityState !== 'visible') return;
    if (!document.hasFocus()) return;
    // No overlay guard: autolock must fire in ANY situation once idle passes
    // the threshold. Active dialog use resets the clock through the
    // capture-phase input listeners, so an interactive dialog is never locked
    // prematurely.
    const min = idleMinutes();
    if (min <= 0) return;
    if (Date.now() - lastActivity >= min * 60000) {
      window.ShellSessions.lock();
    }
  };

  // Only the visible tab evaluates idle: a hidden tab's stale clock must not
  // lock the tab the user is actively working in (and thereby all tabs via
  // the shells-lock-req storage signal). When the active tab becomes visible
  // again, check immediately so an away-period (window minimized/behind)
  // still counts as idle instead of being erased on arrival.
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') maybeLock();
  });

  setInterval(maybeLock, 30000);
})();

window._clearTouchSelection = function(term) {
  try { term.clearSelection(); } catch (_) {}
  try {
    const selection = window.getSelection && window.getSelection();
    if (selection && selection.rangeCount > 0) selection.removeAllRanges();
  } catch (_) {}
};

window._getScaledCoords = function(term, clientX, clientY) {
  const sid = window.ShellSessions._scaleCoordSid;
  const session = sid && window.ShellSessions.sessions.get(sid);
  return window.ShellSessions._scaledCoords(session, sid, clientX, clientY);
};

window._dispatchTerminalWheel = function(term, clientX, clientY, deltaY) {
  const target = term.element?.querySelector('.xterm-screen') || term.element;
  if (!target) return;
  const sc = window._getScaledCoords(term, clientX, clientY);
  // A full-screen TUI that enables mouse tracking receives the wheel as a mouse
  // report and scrolls with the opposite direction of the terminal's scrollback.
  // Invert the delta so swipe up/down feels consistent with plain shells.
  let d = deltaY;
  try {
    const mm = term.modes && term.modes.mouseTrackingMode;
    if (mm && mm !== 'none') d = -deltaY;
  } catch (_) {}
  target.dispatchEvent(new WheelEvent('wheel', {
    clientX: sc.clientX,
    clientY: sc.clientY,
    deltaY: d,
    deltaMode: 0,
    bubbles: true,
    cancelable: true,
  }));
};

window._dispatchTerminalMouse = function(term, type, clientX, clientY, buttons) {
  const target = term.element?.querySelector('.xterm-screen') || term.element;
  if (!target) return;
  const sc = window._getScaledCoords(term, clientX, clientY);
  target.dispatchEvent(new MouseEvent(type, {
    clientX: sc.clientX,
    clientY: sc.clientY,
    button: 0,
    buttons,
    detail: 1, // xterm's selection switches on click count; 0 = ignored
    bubbles: true,
    cancelable: true,
  }));
};

window._focusWithoutScroll = function(term) {
  try {
    term.focus({ preventScroll: true });
  } catch (_) {
    term.focus();
  }
};

/**
 * @typedef {Object} Session
 * @property {any} term - Xterm instance
 * @property {any} fitAddon - Fit addon instance
 * @property {HTMLElement} tile - Tile DOM element
 * @property {ResizeObserver} ro - Resize observer
 * @property {boolean} isAsleep - Whether session is in sleep mode
 * @property {boolean} remotelyClosed - If session was closed from another device
 * @property {string} title - Cached title
 * @property {boolean} [mounting] - Internal flag
 */

// Idle bell: ring when a screen that was continuously redrawing goes silent —
// an agent CLI (spinner, timer, effects) finishing or asking a question. A run
// is output frames with gaps ≤ RUN_GAP_MS; it rings once it has been silent for
// RUN_GAP_MS, if it lasted ≥ MIN_RUN_MS and the user didn't end it by typing.
// One-shot bursts (resize repaint, reattach/resume replay) and periodic output
// (watch -n 5) never form a run, so they can't ring.
const RUN_GAP_MS = 2500;
const MIN_RUN_MS = 8000;
// Output within INPUT_IDLE_MS of a keystroke is echo, not activity.
const INPUT_IDLE_MS = 5000;
// After any bell sound the session is muted for BELL_COOLDOWN_MS, so a runaway
// stream of BELs (\a) can't beep-spam. The latched attention icon still shows.
const BELL_COOLDOWN_MS = 1500;

// Advance a session's run state; `frame` = output arrived now. Returns true when
// a run just ended that should ring. Frame-driven too, so a throttled timer in a
// background tab can't drop a ring by missing the gap.
function runTick(s, now, frame) {
  let ring = false;
  if (s._runStart && now - s.lastOutputAt >= RUN_GAP_MS) {
    ring = s.lastOutputAt - s._runStart >= MIN_RUN_MS && s.lastInputAt <= s.lastOutputAt;
    s._runStart = 0;
  }
  if (frame) { if (!s._runStart) s._runStart = now; s.lastOutputAt = now; }
  return ring;
}

window.ShellSessions = {
  sessions: new Map(),
  activeId: null,
  masterId: null,
  _bellSuppressed: true,
  layoutMode: 'auto',
  _fontSize: null,
  _searchState: null,
  _searchDecorations: null,

  ws: null,
  _wsReady: false,
  _wsPromise: null,
  _reconnectTimer: null,
  cryptoState: null,
  _sendQueue: Promise.resolve(),
  _secretHash: null,
  _secretCancelled: false,
  _loadScreenDismissed: false,
  _fullSplashTimer: null,
  _ptySizes: new Map(),
  _isActiveClient: new Map(),
  _isDeletingConn: new Set(),
};

window.ShellSessions = Object.assign(window.ShellSessions, {
  lock() {
    // Most secure lock: clear the cached secret and reload the page. This
    // destroys all in-page state — there is no modal layer to bypass via the
    // console and no secret retained in memory. The server keeps the PTYs
    // alive across the disconnect, so re-entering the secret reattaches the
    // existing terminals via restore().
    lockPending = true; // suppress any in-flight PBKDF2 continuation from re-caching the secret
    localStorage.removeItem('shells-e2e-secret-hash');
    localStorage.removeItem('shells-e2e-secret-salt');
    this._secretHash = null;
    const secure = location.protocol === 'https:' ? '; secure' : '';
    document.cookie = 'shells-token=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT' + secure;
    localStorage.setItem('shells-lock-req', String(Date.now())); // signal other tabs to lock
    location.reload();
  },

  async sendLockAll() {
    if (!this.sendWs({ type: 'lock-all' })) return false;
    try { await this._sendQueue; } catch (_) {}
    // The frame may have been dropped if the socket closed mid-queue.
    return !!(this.ws && this.ws.readyState === 1);
  },

  getAutolockMin() {
    let min = 0;
    try { min = parseInt(localStorage.getItem('shells-autolock-min'), 10) || 0; } catch (_) {}
    return min;
  },

  setAutolockMin(v) {
    const min = Math.max(0, Math.min(720, Math.round(v) || 0));
    try { localStorage.setItem('shells-autolock-min', String(min)); } catch (_) {}
    return min;
  },

  async getWs() {
    if (this.ws && this.ws.readyState === 1 && this._wsReady) return this.ws;
    if (this._wsPromise) return this._wsPromise;
    // Plain http off localhost is not a secure context: no WebCrypto, so no
    // E2E handshake. Move to https when this port serves it (the default off
    // loopback), else say so once instead of failing and reconnecting forever.
    if (!crypto.subtle) {
      const tls = await fetch('/api/health').then(r => r.json()).then(h => h.tls, () => false);
      if (tls) { location.protocol = 'https:'; throw new Error('moving to https'); }
      const msg = `HTTPS required: start the server with SHELLS_TLS=on and open https://${location.host}`;
      this._updateLoadStatus(msg);
      TuiDialog.toast(msg, 'error');
      throw new Error(msg);
    }

    this._wsPromise = new Promise((resolve, reject) => {
      let settled = false;
      const wsProtocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(`${wsProtocol}//${location.host}/ws`);
      ws.binaryType = 'arraybuffer';
      this.ws = ws;

      this._updateLoadStatus('connecting...');
      this._setLoadProgress(5);

      ws.onopen = async () => {
        try {
          if (this._secretCancelled) { ws.close(); return; }
          this._updateLoadStatus('connected, handshaking...');
          this._setLoadProgress(15);
          this.cryptoState = await window.ShellsCrypto.createCryptoState();
          ws.send(JSON.stringify({ type: 'init-crypto', publicKey: this.cryptoState.publicKeyB64 }));
        } catch (e) {
          this._updateLoadStatus('crypto initialization failed');
          TuiDialog.toast('Crypto initialization failed', 'error');
          ws.close();
        }
      };

      // Decrypts start on arrival (parallel), but frames are HANDLED strictly
      // in arrival order: concurrent WebCrypto results are not spec-guaranteed
      // to resolve in order.
      let rx = Promise.resolve();
      ws.onmessage = (event) => {
        let pre = null;
        if (typeof event.data !== 'string' && this.cryptoState?.cryptoReady) {
          pre = window.ShellsCrypto.decrypt(this.cryptoState, new Uint8Array(event.data).subarray(1));
          pre.catch(() => {}); // surfaced by onMessage's await
        }
        rx = rx.then(() => onMessage(event, pre));
      };
      const onMessage = async (event, pre) => {
        try {
          let type, sid, msg, payload;

          if (typeof event.data === 'string') {
            msg = JSON.parse(event.data);
            type = msg.type;
            sid = msg.sid;
          } else {
            if (!this.cryptoState || !this.cryptoState.cryptoReady) return;
            const raw = new Uint8Array(event.data);
            const frameType = raw[0];
            const ciphertext = raw.subarray(1);
            const plaintext = await (pre || window.ShellsCrypto.decrypt(this.cryptoState, ciphertext));

            if (frameType === 0) { // MSG_TYPE_DATA
              const sidBuf = plaintext.subarray(0, 16);
              sid = window.ShellsCrypto.bufferToSid(sidBuf);
              payload = plaintext.subarray(16);

              if (this._wsReady) {
                const session = this.sessions.get(sid);
              if (session) {
                this._noteOutput(sid, session);
                session.term.write(payload, () => {
                  if (this._pendingSwitcherSessions) this._checkAllReady();
                });
              }
              }
              return;
            } else if (frameType === 1) { // MSG_TYPE_CONTROL
              const decoded = new TextDecoder().decode(plaintext);
              msg = JSON.parse(decoded);
              type = msg.type;
              sid = msg.sid;
              payload = decoded;
            } else {
              return;
            }
          }

          if (type === 'crypto-ack') {
            try {
              if (!msg.authProof || !msg.authChallenge) {
                this._updateLoadStatus('server security update required');
                TuiDialog.toast('Server requires a security update', 'error');
                ws.close(4002, 'Server security update required');
                return;
              }
              // Signed with secretHash, which is also the HKDF salt: sign only the 16-byte hex nonce.
              if (!/^[0-9a-f]{32}$/.test(msg.authChallenge)) throw new Error('Invalid server challenge');

              this._updateLoadStatus('verifying server identity...');
              this._setLoadProgress(25);
              const stored = getStoredFingerprint();

              if (!stored) {
                const fpDisplay = formatFingerprintForDisplay(msg.fingerprint);
                const bodyEl = createFingerprintDialogBody(
                  'The authenticity of host can\'t be established.\n\n' +
                  'SHA256 key fingerprint is:\n\n' +
                  fpDisplay + '\n\n' +
                  'Are you sure you want to continue connecting?'
                );
                const confirmed = await TuiDialog.confirm(
                  'New Server Connection',
                  bodyEl,
                  { confirmText: 'Yes', cancelText: 'No', size: 'medium' }
                );

                if (!confirmed) {
                  this._updateLoadStatus('connection cancelled');
                  ws.close(4000, 'Connection rejected');
                  return;
                }

                setStoredFingerprint(msg.fingerprint);
              } else if (stored !== msg.fingerprint) {
                const oldFp = formatFingerprintForDisplay(stored);
                const newFp = formatFingerprintForDisplay(msg.fingerprint);

                const bodyEl = createFingerprintDialogBody(
                  '@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n' +
                  '@    WARNING: HOST KEY CHANGED    @\n' +
                  '@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\n' +
                  'It is possible that someone is doing something nasty!\n\n' +
                  'Someone could be eavesdropping on you right now\n' +
                  '(man-in-the-middle attack)!\n\n' +
                  'Expected:\n' + oldFp + '\n\nActual:\n' + newFp + '\n\n' +
                  'Are you sure you want to continue connecting?'
                );
                const confirmed = await TuiDialog.confirm(
                  'WARNING: HOST KEY CHANGED',
                  bodyEl,
                  { confirmText: 'Yes', cancelText: 'No', size: 'medium', dangerous: true }
                );

                if (!confirmed) {
                  this._updateLoadStatus('fingerprint mismatch');
                  ws.close(4001, 'Fingerprint mismatch');
                  return;
                }

                setStoredFingerprint(msg.fingerprint);
              }

              this._updateLoadStatus('authenticating...');
              this._setLoadProgress(35);
              if (!this._secretHash) {
                this._secretHash = await resolveSecretHash(msg.salt);
                if (!this._secretHash) {
                  this._updateLoadStatus('secret entry cancelled');
                  ws.close();
                  return;
                }
              }

              this._updateLoadStatus('verifying server proof...');
              this._setLoadProgress(50);
              await window.ShellsCrypto.handleCryptoAck(
                this.cryptoState,
                msg.publicKey,
                this._secretHash,
                msg.authProof
              );

              this._updateLoadStatus('sending credentials...');
              this._setLoadProgress(60);

              const clientAuthProof = await window.ShellsCrypto.generateHMACProof(
                this.cryptoState,
                this.cryptoState.rawPublicKey
              );

              const proofResponse = await window.ShellsCrypto.generateHMACProof(
                this.cryptoState,
                new TextEncoder().encode(msg.authChallenge)
              );

              ws.send(JSON.stringify({
                type: 'crypto-ready',
                authProof: clientAuthProof,
                proofResponse: proofResponse
              }));
            } catch (e) {
              const msg = e.message || 'Unknown error';
              this._updateLoadStatus('handshake failed: ' + msg);
              TuiDialog.toast('Handshake failed: ' + msg, 'error');
              if (msg === 'Server authentication failed') {
                localStorage.removeItem('shells-e2e-secret-hash');
                localStorage.removeItem('shells-e2e-secret-salt');
                this._secretHash = null;
              }
              ws.close();
            }
            return;
          }

          if (!this.cryptoState || !this.cryptoState.cryptoReady) return;

          // Pre-auth: handle auth-success
          if (!this._wsReady) {
            try {
              const inner = JSON.parse(payload);
              if (inner.type === 'auth-success') {
                this._updateLoadStatus('authenticated, syncing...');
                this._setLoadProgress(80);
                const secure = location.protocol === 'https:' ? '; secure' : '';
                document.cookie = `shells-token=${inner.sessionToken}; path=/; samesite=strict` + secure;

                this.sessionToken = inner.sessionToken;
                this._authSessions = inner.sessions || null; // consumed by sync(): no list round trip
                this._wsReady = true;
                // A lock was armed by a previous lock (any path). Now that the
                // user is authenticated again, disarm it so a later bfcache
                // restore doesn't bounce an already-unlocked page back to the
                // secret prompt.
                try { localStorage.removeItem('shells-lock-req'); } catch (_) {}
                this._reconnectDelay = null;
                this._wsPromise = null;
                if (this._fullSplashTimer) {
                  clearTimeout(this._fullSplashTimer);
                  this._fullSplashTimer = null;
                }
                if (this._reconnectTimer) {
                  clearTimeout(this._reconnectTimer);
                  this._reconnectTimer = null;
                }

                // Sessions present before sync() survived the disconnect: their
                // xterm content is still intact, so re-attach with resume to
                // skip the server-side reset + full replay (no jump-to-top).
                const resumed = new Set(this.sessions.keys());

                await this.sync();

                for (const [sid, s] of this.sessions) {
                  await this.sendWs({ type: 'attach', sid, cols: s.term.cols, rows: s.term.rows, resume: resumed.has(sid) });
                  if (s.isAsleep) await this.sendWs({ type: 'pause', sid });
                }
                this._setLoadProgress(100);
                this._dismissLoadScreen();
                settled = true;
                resolve(ws);
                return;
              }
            } catch (e) {
              this._updateLoadStatus('authentication failed');
              TuiDialog.toast('Authentication failed', 'error');
              localStorage.removeItem('shells-e2e-secret-hash');
              localStorage.removeItem('shells-e2e-secret-salt');
              this._secretHash = null;
              this._secretCancelled = false;
              this.cryptoState = null;
              ws.close(4001, 'Wrong secret');
            }
            return;
          }

          // Authenticated: control messages
          try {
            const inner = JSON.parse(payload);

            if (inner.type === 'created') {
              if (!this.sessions.has(inner.sid)) {
                this.mount(inner.sid, inner.title, inner.cwd, inner.isRemote ? this._getRemoteBadgeFromTitle(inner.title) : null);
              }
              return;
            }

            if (inner.type === 'lock-all') {
              // Another device requested a global lock: lock this client too.
              this.lock();
              return;
            }

            const session = this.sessions.get(inner.sid);
            if (!session) return;

            if (inner.type === 'pty-size') {
              this._handlePtySize(inner.sid, inner.cols, inner.rows, inner.isActive);
            } else if (inner.type === 'reset') {
              session.term.reset();
            } else if (inner.type === 'activity') {
              if (inner.bytes > 0) this._noteOutput(inner.sid, session);
            } else if (inner.type === 'exit') {
              if (session.remotelyClosed) return;
              this._showTuiStatus(inner.sid, `Process Exited (code ${inner.exitCode}) · Click to discard`, 'error');
            } else if (inner.type === 'gone') {
              if (session.remotelyClosed) return;
              session.remotelyClosed = true;
              this._showTuiStatus(inner.sid, 'Session Closed Remotely · Click to discard', 'info');
            } else if (inner.type === 'error') {
              session.term.write(`\r\n[Error: ${inner.message}]\r\n`);
            }
          } catch (e) {}
        } catch (e) {
          console.error('[WS] Message error:', e);
          if (!settled) {
            settled = true;
            reject(e);
          }
        }
      };

      ws.onclose = () => {
        this._wsReady = false;
        this._wsPromise = null;
        this.cryptoState = null;
        if (!settled) {
          settled = true;
          reject(new Error('WebSocket closed before authentication'));
        }
        if (this._secretCancelled) {
          this._updateLoadStatus('secret entry cancelled');
          for (const sid of Array.from(this.sessions.keys())) {
            this.destroy(sid, false);
          }
          this._secretCancelled = false;
          this._secretHash = null;
          return;
        }
        this._showLoadScreen(true);
        this._setLoadProgress(0);
        if (!this._reconnectDelay) this._reconnectDelay = 1000;
        else this._reconnectDelay = Math.min(this._reconnectDelay * 2, 30000);
        const delay = Math.round(this._reconnectDelay / 1000);
        this._updateLoadStatus(`reconnecting in ${delay}s...`);
        if (this._fullSplashTimer) clearTimeout(this._fullSplashTimer);
        this._fullSplashTimer = setTimeout(() => {
          if (!this._wsReady) this._showLoadScreen(false);
        }, 4000);

        if (this._reconnectTimer) clearTimeout(this._reconnectTimer);
        this._reconnectTimer = setTimeout(() => {
          this.getWs().catch(() => {});
        }, 2000);
      };

      ws.onerror = () => {
        this._updateLoadStatus('connection failed');
        TuiDialog.toast('Connection failed — server may be unavailable', 'error');
        this._wsPromise = null;
        if (!settled) {
          settled = true;
          reject(new Error('WebSocket connection failed'));
        }
      };
    });

    return this._wsPromise;
  },

  async sendWs(msg) {
    if (this.ws && this.ws.readyState === 1 && this._wsReady) {
      if (msg.type === 'data') {
        const payload = msg.data;
        const sid = msg.sid;

        this._sendQueue = this._sendQueue.then(async () => {
          try {
            const sidBuf = window.ShellsCrypto.sidToBuffer(sid);
            const dataBuf = (typeof payload === 'string') ? new TextEncoder().encode(payload) : payload;
            const plaintext = new Uint8Array(16 + dataBuf.length);
            plaintext.set(sidBuf);
            plaintext.set(dataBuf, 16);

            const encrypted = await window.ShellsCrypto.encrypt(this.cryptoState, plaintext);
            const frame = new Uint8Array(1 + encrypted.length);
            frame[0] = 0; // MSG_TYPE_DATA
            frame.set(encrypted, 1);
            if (this.ws && this.ws.readyState === 1) {
              this.ws.send(frame.buffer);
            }
          } catch (e) {
            console.error('[WS] Encryption error:', e);
          }
        }).catch(err => {
          console.error('[WS] Queue error:', err);
        });
        return true;
      }
      
      this._sendQueue = this._sendQueue.then(async () => {
        try {
          const encrypted = await window.ShellsCrypto.encrypt(this.cryptoState, JSON.stringify(msg));
          const frame = new Uint8Array(1 + encrypted.length);
          frame[0] = 1; // MSG_TYPE_CONTROL
          frame.set(encrypted, 1);
          if (this.ws && this.ws.readyState === 1) {
            this.ws.send(frame.buffer);
          }
        } catch (e) {
          console.error('[WS] Encryption error:', e);
        }
      }).catch(err => {
        console.error('[WS] Queue error:', err);
      });
      return true;
    }
    return false;
  },

  /**
   * Syncs the local terminal list with the server's master list.
   * Useful for catching up after a reconnection.
   */
  async sync() {
    try {
      // The session list rides on auth-success (fetched only as a fallback);
      // the SSH list only feeds the backend picker, which awaits _sshLoad, so
      // it stays off the attach path.
      const pre = this._authSessions;
      this._authSessions = null;
      this._sshLoad = this.fetchSshConnections();
      const { ok, data: list } = pre ? { ok: true, data: pre } : await this.encryptedFetch('/api/sessions', { _method: 'GET' });
      if (!ok) return;

      // Update existing or add new
      for (const s of list) {
        if (!this.sessions.has(s.id)) {
          this.mount(s.id, s.title, s.cwd, s.isRemote ? this._getRemoteBadgeFromTitle(s.title) : null);
        }
      }

      // Cleanup local sessions that no longer exist on server
      const serverIds = new Set(list.map(s => s.id));
      const destroyPromises = [];
      for (const localId of Array.from(this.sessions.keys())) {
        if (!serverIds.has(localId)) {
          const s = this.sessions.get(localId);
          if (s && !s.mounting) {
            destroyPromises.push(this.destroy(localId, false));
          }
        }
      }
      await Promise.all(destroyPromises);

      // If everything was wiped (e.g. server restart), create a fresh one
      if (this.sessions.size === 0 && !destroyPromises.length) {
        const result = await this.promptCreate();
        if (!result && this.sessions.size === 0) this.showEmptyState();
        this._dismissLoadScreen();
      }
    } catch (e) {
      console.error('[Sync] Error:', e);
    }
  },

  STORAGE_KEYS: {
    ACTIVE_ID: 'shells-active-id',
    MASTER_ID: 'shells-master-id',
    LAYOUT_MODE: 'shells-layout-mode',
    SESSION_ORDER: 'shells-session-order',
  },

  _recentPaths: [],
  _sshRecentPaths: {},
  _recentCommands: [],
  _recentBackends: [],
  _sshRecentCommands: {},

  saveState() {
    try {
      localStorage.setItem(this.STORAGE_KEYS.ACTIVE_ID, this.activeId || '');
      localStorage.setItem(this.STORAGE_KEYS.MASTER_ID, this.masterId || '');
      localStorage.setItem(this.STORAGE_KEYS.LAYOUT_MODE, this.layoutMode);
      localStorage.setItem(this.STORAGE_KEYS.SESSION_ORDER, JSON.stringify(Array.from(this.sessions.keys())));
    } catch (e) {
      console.warn('Failed to save state to localStorage:', e);
    }
  },

  setLayout(modeId) {
    this.layoutMode = modeId;
    this.saveState();
    window.ShellLayout.updateGrid(this.sessions, this.layoutMode);
    window.TuiDialog.toast('Layout: ' + this.layoutMode.charAt(0).toUpperCase() + this.layoutMode.slice(1), 'success');
  },

  cycleLayout() {
    if (window.ShellLayout && window.ShellLayout.picker) {
      window.ShellLayout.picker.open();
    }
  },

  promoteToMaster(id) {
    this.masterId = id;
    this.saveState();
    window.ShellLayout.updateGrid(this.sessions, this.layoutMode);
    window.ShellLayout.updateActiveHighlight(this.activeId, this.masterId);
  },

  headers() {
    return this.sessionToken ? { 'X-Shells-Token': this.sessionToken } : {};
  },

  async encryptedFetch(url, params = {}) {
    // The WS can drop while the page is backgrounded (camera app, file
    // picker); its reconnect rebuilds the keys, so wait for it.
    if (!this.cryptoState || !this.cryptoState.apiKey) await this.getWs();
    if (!this.cryptoState || !this.cryptoState.apiKey) {
      throw new Error('Encryption not ready');
    }
    const plaintext = JSON.stringify(params);
    const enc = await window.ShellsCrypto.encryptPayload(this.cryptoState.apiKey, plaintext);
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Shells-Encrypted': '1', ...this.headers() },
      body: JSON.stringify(enc),
    });
    if (res.status === 204) return { ok: true, status: 204, data: null };
    try {
      if (res.headers.get('x-shells-encrypted') === '1') {
        const raw = await res.json();
        const decrypted = await window.ShellsCrypto.decryptPayload(this.cryptoState.apiKey, raw.nonce, raw.ciphertext);
        const data = JSON.parse(decrypted);
        if (data && data.error) return { ok: false, status: res.status, data, error: data.error };
        if (!res.ok) return { ok: false, status: res.status, data, error: (data && data.error) || `HTTP ${res.status}` };
        return { ok: true, status: res.status, data };
      }
      const data = await res.json();
      if (data && data.error) return { ok: false, status: res.status, data, error: data.error };
      if (!res.ok) return { ok: false, status: res.status, data, error: (data && data.error) || `HTTP ${res.status}` };
      return { ok: true, status: res.status, data };
    } catch (e) {
      return { ok: false, status: res.status, data: null, error: e.message };
    }
  },

  _getBadgeInfo(path) {
    if (!path) return { text: '??', color: '#888' };
    const p = this._normalizePath(path);
    const parts = p.split('/').filter(Boolean);
    const last = parts.length > 0 ? parts[parts.length - 1] : 'ROOT';
    
    let text;
    if (last === 'ROOT') text = 'RO';
    else if (last.length === 1) text = (last[0] + last[0]).toUpperCase();
    else text = (last[0] + last[last.length - 1]).toUpperCase();

    // Deterministic color (high saturation, light enough for black text)
    const color = `hsl(${this._hashHue(p)}, 70%, 70%)`;

    return { text, color };
  },

  _hashHue(str) {
    let hash = 0;
    for (let i = 0; i < str.length; i++) {
      hash = str.charCodeAt(i) + ((hash << 5) - hash);
    }
    return Math.abs(hash % 360);
  },

  _makeBadge(color, text, zeroMargin) {
    const el = document.createElement('span');
    el.className = 'project-badge';
    el.style.backgroundColor = color;
    if (zeroMargin) el.style.marginRight = '0';
    el.textContent = text;
    return el;
  },

  _getBackendBadge(conn) {
    if (!conn) return { text: '??', color: 'hsl(0, 0%, 70%)' };

    const rawHost = conn.hostname || conn.host || '';
    const host = rawHost.split(':')[0];
    const segments = host.split('.');
    const isIP = /^\d+(\.\d+){3}$/.test(host);
    const part = isIP ? segments[segments.length - 1] : segments[0];

    let text;
    if (!part) text = '??';
    else if (part.length === 1) text = (part + part).toUpperCase();
    else text = (part[0] + part.slice(-1)).toUpperCase();

    const label = this._connLabel(conn);
    return { text, color: `hsl(${this._hashHue(label)}, 70%, 70%)` };
  },

  _getRemoteBadgeFromTitle(title) {
    if (!title) return null;
    // Server titles: "ssh: user@host", "ssh: hostname" (when hostname is known)
    // or "shells: hostname" (a shells remote).
    const body = title.replace(/^(ssh|shells): /, '');
    const match = body.match(/([a-zA-Z0-9_.-]+)@([a-zA-Z0-9.-]+)/);
    if (match) return this._getBackendBadge({ user: match[1], host: match[2], port: 22 });
    const host = body.trim();
    if (host && /^[a-zA-Z0-9.-]+$/.test(host)) return this._getBackendBadge({ host, port: 22 });
    return null;
  },

  // Per-second evaluator: badge pulse ("running now", PULSE_MS) and the idle
  // bell (see runTick). The accent bell icon latches on until the shell is
  // activated (attention marker). While a session is paused its output is
  // buffered server-side and only ≤1s `activity` heartbeats arrive, which keep
  // the run continuous, so a blurred agent still rings when it goes idle.
  _evalBusy() {
    const now = Date.now();
    const PULSE_MS = 1500;
    const fsBar = document.querySelector('.fs-tab-bar');
    for (const [id, s] of this.sessions) {
      if (!s.term || !s.tile) continue;
      const pulsing = now - s.lastOutputAt < PULSE_MS;
      s._busy = pulsing;
      const showPulse = pulsing && id !== this.activeId;
      s.tile.classList.toggle('tile--busy', showPulse);
      const card = window.ShellSwitcher?.visible ? document.querySelector(`.switcher-card[data-sid="${id}"]`) : null;
      if (card) card.classList.toggle('switcher-card--busy', pulsing);
      s.tile.classList.toggle('tile--bell', s._bellLatched);
      if (card) card.classList.toggle('switcher-card--bell', s._bellLatched);
      const fsTab = fsBar ? fsBar.querySelector(`.fs-tab[data-session-id="${id}"]`) : null;
      if (fsTab) fsTab.classList.toggle('fs-tab--bell', s._bellLatched);
      if (runTick(s, now, false)) this._ringBell(id, s);
    }
  },

  _noteOutput(id, session) {
    const now = Date.now();
    if (now - session.lastInputAt < INPUT_IDLE_MS) return;
    if (runTick(session, now, true)) this._ringBell(id, session);
  },

  _ringBell(id, s) {
    const now = Date.now();
    if (this._bellSuppressed || now < s._suppressBellUntil) return;
    if (id !== this.activeId) s._bellLatched = true;
    s.tile.classList.add('bell-flash');
    setTimeout(() => { s.tile.classList.remove('bell-flash'); }, 200);
    if (typeof window.playBellSound === 'function') window.playBellSound();
    s._suppressBellUntil = now + BELL_COOLDOWN_MS;
  },

  async restore() {
    if (!this._busyTimer) this._busyTimer = setInterval(() => this._evalBusy(), 1000);
    this._updateLoadStatus('authenticating');
    try {
      this.sessions.clear();
      document.querySelectorAll('.shell-tile').forEach(t => t.remove());
      if (this._switcherFallbackTimer) clearTimeout(this._switcherFallbackTimer);
      this._pendingSwitcherSessions = null;

      let savedLayout = localStorage.getItem(this.STORAGE_KEYS.LAYOUT_MODE);
      let savedMaster = localStorage.getItem(this.STORAGE_KEYS.MASTER_ID);
      let savedActive = localStorage.getItem(this.STORAGE_KEYS.ACTIVE_ID);
      let orderRaw = localStorage.getItem(this.STORAGE_KEYS.SESSION_ORDER);
      if (savedLayout) this.layoutMode = savedLayout;

      // Authenticate via WebSocket first to get the shells-token cookie.
      // Retry a few times — on PWA cold start the first WS attempt may fail
      // due to network stack initialization or SW spin-up.
      let wsOk = false;
      for (let attempt = 0; attempt < 3 && !wsOk; attempt++) {
        try {
          await this.getWs();
          wsOk = true;
        } catch (e) {
          if (attempt < 2) {
            this._updateLoadStatus('retrying connection...');
            await new Promise(r => setTimeout(r, 1500));
          } else {
            throw e;
          }
        }
      }

      this._updateLoadStatus('fetching sessions');
      this._setLoadProgress(85);

      // Sync branding from the server now that we're authenticated.
      if (window.ShellTheme && window.ShellTheme.syncFromServer) window.ShellTheme.syncFromServer();

      const { ok, data: list } = await this.encryptedFetch('/api/sessions', { _method: 'GET' });
      if (!ok) throw new Error('Failed to list sessions');

      if (list.length === 0) {
        this._updateLoadStatus('waiting for path');
        const result = await this.promptCreate();
        if (!result && this.sessions.size === 0) this.showEmptyState();
        this._dismissLoadScreen();
        return;
      }

      if (orderRaw) {
        try {
          const order = JSON.parse(orderRaw);
          if (Array.isArray(order)) {
            list.sort((a, b) => {
              const ia = order.indexOf(a.id);
              const ib = order.indexOf(b.id);
              if (ia === -1 && ib === -1) return 0;
              if (ia === -1) return 1;
              if (ib === -1) return -1;
              return ia - ib;
            });
          }
        } catch (_) {}
      }

      this._updateLoadStatus(`restoring ${list.length} sessions`);
      this._setLoadProgress(90);

      // Sessions restored on this fresh page load are eligible to reclaim the
      // active role (the device the user just opened the app on should rule
      // the PTY dims). Claim only fires once per session, on the attach-ack
      // pty-size, and only if another device currently holds active.
      this._pendingClaimSids = new Set(list.map(s => s.id));
      for (const session of list) {
        if (!this.sessions.has(session.id)) {
          this.mount(session.id, session.title, session.cwd, session.isRemote ? this._getRemoteBadgeFromTitle(session.title) : null);
        }
      }

      if (savedMaster && list.some(s => String(s.id) === savedMaster)) {
        this.masterId = isNaN(Number(savedMaster)) ? savedMaster : Number(savedMaster);
      } else {
        this.masterId = list[list.length - 1].id;
      }

      if (savedActive && list.some(s => String(s.id) === savedActive)) {
        this.setActive(isNaN(Number(savedActive)) ? savedActive : Number(savedActive));
      } else {
        this.setActive(list[list.length - 1].id);
      }


      if (this.sessions.size > 0) {
        this._updateLoadStatus('rendering terminals');
        this._setLoadProgress(95);
        this._pendingSwitcherSessions = new Set(this.sessions.keys());
        this._switcherFallbackTimer = setTimeout(() => {
          this._pendingSwitcherSessions = null;
          this._dismissLoadScreen();
        }, 5000);
        this._checkAllReady();
      } else {
        this._dismissLoadScreen();
      }
    } catch (err) {
      console.error('Restore error:', err);
      if (!crypto.subtle) return; // no secure context: keep the HTTPS notice up
      if (this.sessions.size === 0) {
        const result = await this.promptCreate().catch(() => null);
        if (!result && this.sessions.size === 0) this.showEmptyState();
      }
      this._dismissLoadScreen();
    }
    // Fire-and-forget: notify about a verified newer release (opt-out aware).
    this._checkForUpdates().catch(() => {});
    // Daily auto checks, only while the user is active.
    this._scheduleUpdateCheck();
  },

  isMobile() {
    return window.matchMedia('(max-width: 768px)').matches || ('ontouchstart' in window && window.innerWidth <= 768);
  },

  _pendingSwitcherSessions: null,
  _loadDotFrame: 0,
  _loadDotTimer: null,

  _switcherFallbackTimer: null,


  async destroy(id, callServer = true) {
    const session = this.sessions.get(id);
    if (!session) return;
    
    if (callServer) {
      try {
        await this.encryptedFetch(`/api/sessions/${id}`, { _method: 'DELETE' });
      } catch (_) {}
    }

    if (session.ro) session.ro.disconnect();
    if (session._dragCleanup) session._dragCleanup();
    await this.sendWs({ type: 'detach', sid: id });
    if (session.term) session.term.dispose();
    
    const tile = document.getElementById(`tile-${id}`);
    const cmdBar = document.getElementById('cmd-bar');
    if (cmdBar && tile && tile.contains(cmdBar)) document.getElementById('app').appendChild(cmdBar);
    if (tile) tile.remove();
    
    this.sessions.delete(id);
    this._ptySizes.delete(id);
    this._isActiveClient.delete(id);
    if (this._pendingClaimSids) this._pendingClaimSids.delete(id);
    if (this._lastClaimActive) this._lastClaimActive.delete(id);
    if (this.masterId === id) {
      const remaining = [...this.sessions.keys()];
      this.masterId = remaining.length > 0 ? remaining[remaining.length - 1] : null;
    }
    if (this.activeId === id) {
      const remaining = [...this.sessions.keys()];
      const nextId = remaining.length > 0 ? remaining[remaining.length - 1] : null;
      this.setActive(nextId);
    } else {
      window.ShellLayout.updateActiveHighlight(this.activeId, this.masterId);
    }
    this.saveState();
    this.updateGrid();
    this._refreshFsTabs();
    if (this.sessions.size === 0) {
      this.promptCreate().then(result => {
        if (!result && this.sessions.size === 0) this.showEmptyState();
      });
    }
  },

  mount(id, title, cwd, backendBadge) {
    if (this.sessions.has(id) || document.getElementById(`tile-${id}`)) {
      return;
    }
    this.sessions.set(id, { mounting: true, cwd, backendBadge: backendBadge || null });

    const container = document.getElementById('shell-grid');
    const emptyState = document.getElementById('empty-state');
    if (emptyState) emptyState.remove();

    const tile = document.createElement('div');
    tile.className = 'shell-tile';
    tile.id = `tile-${id}`;

    const header = document.createElement('div');
    header.className = 'tile-header';

    const createBtn = (title, action, shellId, icon, extraClass = '') => {
      const btn = document.createElement('button');
      btn.title = title;
      btn.setAttribute('data-action', action);
      if (shellId) btn.setAttribute('data-shell-id', shellId);
      if (extraClass) btn.classList.add(extraClass);
      btn.innerHTML = icon;
      return btn;
    };

    const switcherBtn = createBtn(window.ShellTheme?.appName || 'Shells', 'show-switcher', null, `<svg viewBox="0 0 512 512" style="width:16px;height:16px"><path d="M256 96 L394.56 176 L394.56 336 L256 416 L117.44 336 L117.44 176 Z" fill="none" stroke="var(--accent)" stroke-width="32" stroke-linejoin="round"/></svg>`, 'tile-logo');

    const bellIcon = document.createElement('span');
    bellIcon.className = 'tile-bell-icon';
    bellIcon.innerHTML = window.Icons.bell;
    header.appendChild(bellIcon);

    if (backendBadge) {
      header.appendChild(this._makeBadge(backendBadge.color, backendBadge.text, true));
    }
    if (cwd) {
      const badge = this._getBadgeInfo(cwd);
      header.appendChild(this._makeBadge(badge.color, badge.text));
    }

    const titleSpan = document.createElement('span');
    titleSpan.className = 'tile-title';
    titleSpan.textContent = title || `shell #${id}`;

    const actions = document.createElement('div');
    actions.className = 'tile-actions';

    const mobile = this.isMobile();
    const isStandalone = window.isStandalonePWA ? window.isStandalonePWA() : false;
    const moreWrap = mobile ? document.createElement('span') : null;
    if (moreWrap) moreWrap.className = 'tile-more';

    const moreBtn = mobile ? createBtn('More', 'toggle-overflow', null, window.Icons.overflow, 'tile-more-btn') : null;
    if (moreBtn) {
      const onOutside = (e) => {
        if (!actions.contains(e.target)) {
          actions.classList.remove('more-open');
          document.removeEventListener('click', onOutside, true);
        }
      };
      moreBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        actions.classList.add('more-open');
        setTimeout(() => document.addEventListener('click', onOutside, true), 0);
      });
    }

    actions.appendChild(switcherBtn);

    const defs = [
      { title: 'Install app', act: 'install-pwa', icon: window.Icons.download, cls: 'install-btn', unlessStandalone: true },
      { title: 'Promote to Master', act: 'promote-master', icon: window.Icons.promote, sid: true, desktopOnly: true },
      { title: 'New shell', act: 'new-shell', icon: window.Icons.plus },
      { title: 'Cycle Layout', act: 'cycle-layout', icon: window.Icons.layout, desktopOnly: true },
      { title: 'Attach files', act: 'attach-files', icon: window.Icons.paperclip, sid: true, mobileOnly: true },
      { title: 'Keyboard', act: 'open-keyboard', icon: window.Icons.keyboard, sid: true, mobileOnly: true },
      { title: 'Choose Theme', act: 'toggle-theme', icon: window.Icons.themeCircle, overflow: true },
      { title: 'Smaller font', act: 'font-minus', icon: '<span class="fs-a">A</span>', overflow: true },
      { title: 'Bigger font', act: 'font-plus', icon: '<span class="fs-a fs-a--lg">A</span>', overflow: true },
      { title: 'Search', act: 'open-search', icon: window.Icons.search, sid: true, overflow: true },
      { title: 'Fullscreen', act: 'toggle-fullscreen', icon: window.Icons.maximize, sid: true, overflow: true },
      { title: 'Close', act: 'destroy-shell', icon: window.Icons.close, sid: true },
      { title: 'Lock', act: 'lock', icon: window.Icons.lock },
    ];

    let firstOverflow = true;
    for (const d of defs) {
      if ((d.mobileOnly && !mobile) || (d.desktopOnly && mobile) || (d.unlessStandalone && isStandalone)) continue;
      const btn = createBtn(d.title, d.act, d.sid ? id : null, d.icon, d.cls || '');
      if (moreBtn && d.overflow) {
        if (firstOverflow) {
          firstOverflow = false;
          actions.appendChild(moreBtn);
          actions.appendChild(moreWrap);
        }
        moreWrap.appendChild(btn);
      } else {
        actions.appendChild(btn);
      }
    }

    header.appendChild(titleSpan);
    header.appendChild(actions);

    const body = document.createElement('div');
    body.className = 'tile-body';
    body.id = `term-${id}`;

    tile.appendChild(header);
    tile.appendChild(body);

    tile.addEventListener('mousedown', (e) => {
      // Desktop: pressing the header (buttons, title, blank space) must not
      // move focus off the terminal setActive just focused; clicks still
      // fire. Mobile untouched.
      if (!this.isMobile() && e.target.closest('.tile-header')) e.preventDefault();
      if (e.target.closest('.fs-tab-bar')) return;
      this.setActive(id);
      if (e.target && e.target.closest('#cmd-bar, #cmd-input, textarea, input, button, [contenteditable="true"]')) return;
      window._focusWithoutScroll(term);
      this._claimActiveIfNeeded(id);
    });
    container.appendChild(tile);
    this._refreshFsTabs();

    const term = new Terminal({
      cursorBlink: true,
      fontSize: this._getFontSize(),
      lineHeight: 1,
      fontFamily: "'Fira Code', monospace",
      // mobile gets a lighter scrollback so resizes don't re-wrap a huge buffer (the full 5000 stays on desktop)
      scrollback: this.isMobile() ? 1500 : 5000,
      theme: (window.ShellTheme && window.ShellTheme.xtermTheme) || window.darkTheme || { background: '#000000' },
      allowTransparency: false,
      allowProposedApi: true,
      drawBoldTextInBrightColors: true,
      minimumContrastRatio: 4.5,
      // Typing snaps to the prompt like a native terminal; mobile keeps the
      // viewport still (IME/keyboard events there would yank it).
      scrollOnUserInput: !this.isMobile(),
      smoothScrollDuration: 0,
      fastScrollModifier: 'alt',
      macOptionClickForcesSelection: true,
      fastScrollSensitivity: 5,
      scrollSensitivity: 1,
    });

    const fitAddon = new FitAddon.FitAddon();
    term.loadAddon(fitAddon);
    term.open(body);

    this._loadWebgl(term, fitAddon);

    term.loadAddon(new Unicode11Addon.Unicode11Addon());
    term.unicode.activeVersion = '11';

    term.loadAddon(new ClipboardAddon.ClipboardAddon());
    term.loadAddon(new WebLinksAddon.WebLinksAddon());
    this._pathLinks(term, id);

    let searchAddon = null;
    if (window.SearchAddon && window.SearchAddon.SearchAddon) {
      try {
        searchAddon = new SearchAddon.SearchAddon();
        term.loadAddon(searchAddon);
      } catch (_) { searchAddon = null; }
    }

    term.attachCustomKeyEventHandler((e) => {
      if (e.key === 'Enter' && e.shiftKey) {
        if (e.type === 'keydown') {
          this.sendWs({ type: 'data', sid: id, data: '\n' });
        }
        return false;
      }
      // App shortcuts (app.js, window keydown) must not also reach the shell: xterm sees them first,
      // e.g. Alt+N would send ESC n (readline history search) and swallow the next typed line
      // (Alt+N/Q only as plain letters — see altLetter in app.js)
      if ((e.altKey && !e.ctrlKey && ((e.shiftKey && ['ArrowLeft', 'ArrowRight'].includes(e.code)) || ['n', 'q'].includes(e.key.toLowerCase())))
        || (e.ctrlKey && !e.altKey && (e.code === 'Tab' || (e.shiftKey && e.code === 'KeyF' && searchAddon)))
        || this.fontZoomDelta(e) !== null
        || (e.key === 'F11' && navigator.keyboard?.lock)) {
        return false;
      }
      // Ctrl+Shift+C: copy selection (Chrome/Edge otherwise open DevTools inspector)
      if (e.ctrlKey && e.shiftKey && !e.altKey && e.code === 'KeyC') {
        e.preventDefault();
        if (e.type === 'keydown' && term.hasSelection()) {
          navigator.clipboard?.writeText(term.getSelection()).catch(() => {});
        }
        return false;
      }
      // Ctrl+V, Ctrl+Shift+V, Cmd+V: let browser paste event fire naturally
      // (prevents xterm on Linux from consuming Ctrl+V and sending raw \x16 to the PTY,
      // which causes CLI tools like Codex to trigger broken local X11 clipboard attempts)
      if ((e.ctrlKey || e.metaKey) && !e.altKey && (e.code === 'KeyV' || e.key.toLowerCase() === 'v')) {
        return false;
      }
      return true;
    });

    // X11-style primary selection: select copies, middle-click pastes (shared across tiles)
    term.onSelectionChange(() => { if (term.hasSelection()) this._primarySel = term.getSelection(); });
    const onMiddle = (e) => {
      if (e.button !== 1) return;
      const mm = term.modes && term.modes.mouseTrackingMode;
      if (mm && mm !== 'none' && !e.shiftKey) return; // mouse-aware TUI gets the click
      e.preventDefault(); // blocks Windows autoscroll + browser's native Linux primary paste (would double)
      if (e.type === 'mousedown' && this._primarySel) term.paste(this._primarySel);
    };
    body.addEventListener('mousedown', onMiddle, true);
    body.addEventListener('mouseup', onMiddle, true);
    body.addEventListener('paste', (e) => this._handleTerminalPaste(e, term, id), true);
    body.addEventListener('dragover', (e) => this._handleTerminalDragOver(e), false);
    body.addEventListener('drop', (e) => this._handleTerminalDrop(e, term, id), false);

    const gestureLayer = document.createElement('div');
    gestureLayer.className = 'mobile-gesture-layer';
    body.appendChild(gestureLayer);

      let _realFocus = null;
      if (this.isMobile()) {
        const textarea = term.element?.querySelector('textarea.xterm-helper-textarea');
        if (textarea) {
          textarea.setAttribute('autocapitalize', 'none');
          textarea.setAttribute('inputmode', 'url');
          textarea.setAttribute('enterkeyhint', 'enter'); // url mode drops multi-line, so Chrome would make Enter "next" (jumps to #cmd-input)
          textarea.focus = () => {};
          // xterm treats Android as Linux: every selection runs textarea.select() (primary-selection hook), which focuses natively and toggles the keyboard
          textarea.select = () => {};
          _realFocus = () => { textarea.blur(); HTMLElement.prototype.focus.call(textarea); };
          // After a paste the IME reopens the last word as a composition (autocorrect); xterm's overlay
          // would draw it again at the cursor although it's already sent — hide the overlay for that one
          let compStart = '';
          textarea.addEventListener('compositionstart', () => { compStart = textarea.value; }, true);
          textarea.addEventListener('compositionupdate', (e) => {
            if (e.data && compStart.endsWith(e.data)) term.element.querySelector('.composition-view')?.style.setProperty('visibility', 'hidden');
          }, true);
          textarea.addEventListener('compositionend', () => term.element.querySelector('.composition-view')?.style.removeProperty('visibility'), true);
          // URL-mode keyboards send / . - as keydown(229) + plain insertText, no keyup between; xterm only clears
          // its keydown-seen flag on keyup, so it drops the input as already handled — deliver it ourselves.
          // Not preventDefault: the IME's autocorrect reads the textarea, it must keep the char (else words merge)
          let imeKey = false;
          textarea.addEventListener('keydown', (e) => { imeKey = e.keyCode === 229; }, true);
          textarea.addEventListener('keyup', () => { imeKey = false; }, true);
          textarea.addEventListener('input', (e) => {
            // right after a compositionend xterm's deferred send picks the char up from the textarea itself
            // (ponytail: private xterm field, pinned vendor build — recheck on xterm upgrade)
            if (term._core?._compositionHelper?._isSendingComposition) return;
            if (imeKey && !e.isComposing && e.inputType === 'insertText' && e.data) term.input(e.data);
          }, true);
        }
      }

      let touchGesture = { active: false, mode: 'idle', startX: 0, startY: 0, lastY: 0, longPressTimer: null, allowNativeSelection: false, lastTapTime: 0, lastTapX: 0, lastTapY: 0 };
      const resetTouchGesture = () => {
        clearTimeout(touchGesture.longPressTimer);
        touchGesture.active = false;
        touchGesture.mode = 'idle';
        touchGesture.allowNativeSelection = false;
        gestureLayer.classList.remove('selection-mode');
      };

      gestureLayer.addEventListener('touchstart', (e) => {
        if (e.touches.length !== 1) { resetTouchGesture(); return; }
        e.preventDefault(); e.stopPropagation();
        window._clearTouchSelection(term);
        this.setActive(id);
        this._claimActiveIfNeeded(id);
        window.ShellSessions._scaleCoordSid = id;
        const touch = e.touches[0];
        touchGesture.active = true; touchGesture.mode = 'tap';
        touchGesture.startX = touch.clientX; touchGesture.startY = touch.clientY; touchGesture.lastY = touch.clientY;
        touchGesture.longPressTimer = setTimeout(() => {
          if (!touchGesture.active || touchGesture.mode !== 'tap') return;
          touchGesture.allowNativeSelection = true; touchGesture.mode = 'select';
          gestureLayer.classList.add('selection-mode');
          window._dispatchTerminalMouse(term, 'mousedown', touch.clientX, touch.clientY, 1);
        }, 450);
      }, { capture: true, passive: false });

      gestureLayer.addEventListener('touchmove', (e) => {
        if (!touchGesture.active || e.touches.length !== 1) return;
        const touch = e.touches[0];
        const dx = touch.clientX - touchGesture.startX;
        const dy = touch.clientY - touchGesture.startY;
        e.preventDefault(); e.stopPropagation();
        window.ShellSessions._scaleCoordSid = id;
        // Touch events stay bound to the gesture layer, so drive xterm's drag-select by hand
        if (touchGesture.allowNativeSelection) { window._dispatchTerminalMouse(term, 'mousemove', touch.clientX, touch.clientY, 1); return; }
        if (touchGesture.mode === 'tap') {
          if (Math.abs(dx) < 10 && Math.abs(dy) < 10) return;
          clearTimeout(touchGesture.longPressTimer);
          touchGesture.mode = Math.abs(dx) > Math.abs(dy) * 1.25 ? 'horizontal' : 'vertical';
        }
        if (touchGesture.mode === 'vertical') {
          const deltaY = touchGesture.lastY - touch.clientY;
          touchGesture.lastY = touch.clientY;
          if (Math.abs(deltaY) >= 1) window._dispatchTerminalWheel(term, touch.clientX, touch.clientY, deltaY * 3);
        }
      }, { capture: true, passive: false });

      gestureLayer.addEventListener('touchend', (e) => {
        clearTimeout(touchGesture.longPressTimer);
        window.ShellSessions._scaleCoordSid = id;
        if (touchGesture.allowNativeSelection) {
          e.preventDefault(); e.stopPropagation();
          const touch = e.changedTouches[0];
          if (touch) window._dispatchTerminalMouse(term, 'mouseup', touch.clientX, touch.clientY, 0);
          // No native copy menu over a canvas: copy on release (touchend is a user gesture)
          if (term.hasSelection()) navigator.clipboard?.writeText(term.getSelection()).catch(() => {});
          resetTouchGesture(); return;
        }
        e.preventDefault(); e.stopPropagation();
        const touch = e.changedTouches[0];
        const dx = touch ? touch.clientX - touchGesture.startX : 0;
        const dy = touch ? touch.clientY - touchGesture.startY : 0;
        if (touchGesture.mode === 'tap' && touch) {
          const now = Date.now();
          const isDoubleTap = (now - touchGesture.lastTapTime) < 300
            && Math.abs(touch.clientX - touchGesture.lastTapX) < 30
            && Math.abs(touch.clientY - touchGesture.lastTapY) < 30;
          if (isDoubleTap) {
            touchGesture.lastTapTime = 0;
          } else {
            touchGesture.lastTapTime = now;
            touchGesture.lastTapX = touch.clientX;
            touchGesture.lastTapY = touch.clientY;
          }
          window._dispatchTerminalMouse(term, 'mousemove', touch.clientX, touch.clientY, 0); // hover first: web-links only activates a link it saw under the pointer
          window._dispatchTerminalMouse(term, 'mousedown', touch.clientX, touch.clientY, 1);
          window._dispatchTerminalMouse(term, 'mouseup', touch.clientX, touch.clientY, 0);
          window._dispatchTerminalMouse(term, 'click', touch.clientX, touch.clientY, 0);
          if (isDoubleTap && _realFocus) {
            // Fullscreen on double-tap only makes sense with a single
            // terminal; with several, lateral swipe switches instead.
            // NOTE: a single tap must never focus the hidden textarea —
            // that would pop the native keyboard on mobile.
            if (this.sessions.size <= 1) {
              const wasFs = tile.classList.contains('fullscreen');
              if (!wasFs) {
                this.toggleFullscreen(id);
                tile.dataset.autoFs = '1';
              }
            }
            _realFocus();
          }
          resetTouchGesture();
        } else if (touchGesture.mode === 'horizontal' && Math.abs(dx) > 80 && Math.abs(dy) < 60) {
          if (this.sessions.size > 1) {
            if (dx > 0) this.previous(); else this.next();
            this._claimActiveIfNeeded(this.activeId);
          }
          resetTouchGesture();
        } else {
          resetTouchGesture();
        }
      }, { capture: true });
      gestureLayer.addEventListener('touchcancel', resetTouchGesture, { capture: true });

    const fitPreservingView = () => {
      const b = term.buffer && term.buffer.active;
      const vy = b ? b.viewportY : 0;
      const by = b ? b.baseY : 0;
      try { fitAddon.fit(); } catch (_) {}
      // A rows-only resize does not rewrap content: restore the viewport so the
      // user keeps seeing the same content (baseY unchanged proves no reflow).
      requestAnimationFrame(() => {
        const b2 = term.buffer && term.buffer.active;
        if (b2 && b2.baseY === by && b2.viewportY !== vy) {
          try { term.scrollLines(vy - b2.viewportY); } catch (_) {}
        }
      });
    };

    const ro = new ResizeObserver(() => {
      try {
        const isActive = this._isActiveClient.get(id);
        if (isActive !== false) {
          clearTimeout(session._fitSettle);
          session._fitSettle = setTimeout(() => {
            requestAnimationFrame(() => {
              fitPreservingView();
            });
          }, 300);
        } else {
          requestAnimationFrame(() => {
            const proposed = fitAddon.proposeDimensions();
            if (proposed && proposed.cols && proposed.rows) {
              this.sendWs({ type: 'available-size', sid: id, cols: proposed.cols, rows: proposed.rows });
            }
            const ptySize = this._ptySizes.get(id);
            if (ptySize) {
              this._applyScaling(session, id, ptySize.cols, ptySize.rows);
            }
          });
        }
      } catch (_) {}
    });
    ro.observe(body);

    const session = { term, fitAddon, searchAddon, tile, cwd, ro, backendBadge: backendBadge || null, isAsleep: false, title: title || `shell #${id}`, _suppressBellUntil: Date.now() + 3000, _scaleFactor: 1.0, _cachedBodyRect: null, lastOutputAt: 0, _busy: false, _runStart: 0, lastInputAt: 0, _bellLatched: false, _fitSettle: null };

    term.onBell(() => this._ringBell(id, session));

    term.onTitleChange((t) => {
      const newTitle = t || `shell #${id}`;
      if (newTitle === session.title) return;
      session.title = newTitle;

      const el = tile.querySelector('.tile-title');
      if (el) el.textContent = newTitle;
      this._updateFsTabTitle(id, newTitle);
      if (id === this.activeId) document.title = `${window.ShellTheme?.appName || 'Shells'} - ${newTitle}`;
      this.sendWs({ type: 'title', sid: id, title: t });
    });

    term.onData((data) => {
      session.lastInputAt = Date.now();
      this.sendWs({ type: 'data', sid: id, data });
    });
    term.onResize(({ cols, rows }) => {
      if (this._isActiveClient.get(id) !== false) {
        this.sendWs({ type: 'resize', sid: id, cols, rows });
      }
    });
    this.sessions.set(id, session);

    if (this._pendingPtySize?.has(id)) {
      const pending = this._pendingPtySize.get(id);
      this._pendingPtySize.delete(id);
      this._handlePtySize(id, pending.cols, pending.rows, pending.isActive);
    }
    
    this.getWs().then(() => {
      this.sendWs({ type: 'attach', sid: id, cols: term.cols, rows: term.rows });
    }).catch(() => {});

    this.updateFontWeights();
    this.updateGrid();
    if (this.activeId === id) window._focusWithoutScroll(term);
  },

  updateFontWeights() {
    const type = document.documentElement.dataset.themeType || 'dark';
    const isDesktop = window.innerWidth > 768;
    const normalWeight = (type === 'light' && isDesktop) ? 300 : 400;
    const boldWeight = (type === 'light' && isDesktop) ? 500 : 700;
    for (const s of this.sessions.values()) {
      if (s.term) {
        s.term.options.fontWeight = normalWeight;
        s.term.options.fontWeightBold = boldWeight;
      }
    }
  },

  setActive(id, slideDir) {
    const prev = this.activeId ? this.sessions.get(this.activeId) : null;
    const wasFullscreen = this.activeId && prev?.tile.classList.contains('fullscreen');
    this.activeId = id;
    if (this._searchState && this._searchState.sid !== id) this.closeSearch();
    const session = this.sessions.get(id);
    if (session) {
      session._bellLatched = false;
      session.tile.classList.remove('tile--bell');
      session.tile.classList.remove('tile--busy');
    }
    this.saveState();
    document.title = session?.title ? `${window.ShellTheme?.appName || 'Shells'} - ${session.title}` : (window.ShellTheme?.appName || 'Shells');
    window.ShellLayout.updateActiveHighlight(this.activeId, this.masterId);
    const cmdBar = document.getElementById('cmd-bar');
    if (cmdBar) {
      if (this.isMobile() && this._wsReady) {
        cmdBar.style.display = '';
        const tile = id ? document.getElementById(`tile-${id}`) : null;
        if (tile) tile.appendChild(cmdBar); else document.getElementById('app').appendChild(cmdBar);
      } else {
        cmdBar.style.display = 'none';
      }
    }
    if (wasFullscreen) {
      document.querySelectorAll('.shell-tile').forEach(t => {
        t.classList.remove('fullscreen');
        this._removeFsTabs(t);
      });
      const session = this.sessions.get(id);
      if (session) {
        session.tile.classList.add('fullscreen');
        this._renderFsTabs(session.tile);
        if (slideDir && prev && prev.tile !== session.tile) {
          const dir = slideDir === 'left' ? -1 : 1;
          const enterFrom = dir * 100;
          const exitTo = -dir * 100;
          prev.tile.style.transition = 'none';
          prev.tile.style.transform = `translateX(0)`;
          prev.tile.style.zIndex = '1000';
          session.tile.style.transition = 'none';
          session.tile.style.transform = `translateX(${enterFrom}%)`;
          session.tile.style.zIndex = '1001';
          session.tile.offsetHeight;
          prev.tile.style.transition = 'transform 0.2s ease-out';
          prev.tile.style.transform = `translateX(${exitTo}%)`;
          session.tile.style.transition = 'transform 0.2s ease-out';
          session.tile.style.transform = 'translateX(0)';
          const cleanup = () => {
            [prev.tile, session.tile].forEach(t => {
              t.style.transition = '';
              t.style.transform = '';
              t.style.zIndex = '';
            });
            prev.tile.classList.remove('fullscreen');
          };
          session.tile.addEventListener('transitionend', cleanup, { once: true });
          setTimeout(cleanup, 250);
        }
      }
    }
    this.updateSleepState();
    this._ensureFullscreenMobile(id);
    if (session?.term) window._focusWithoutScroll(session.term);
  },

  // Typing goes back to the active terminal once a dialog, picker or the
  // switcher closes, unless another overlay or text field took focus. On
  // mobile term.focus is a no-op, so this never pops the soft keyboard.
  refocus() {
    requestAnimationFrame(() => {
      const ae = document.activeElement;
      if (ae && ae !== document.body && (ae.closest('.tui-overlay, #shell-switcher')
        || (['INPUT', 'TEXTAREA'].includes(ae.tagName) && !ae.classList.contains('xterm-helper-textarea')))) return;
      const term = this.sessions.get(this.activeId)?.term;
      if (term) window._focusWithoutScroll(term);
    });
  },

  _ensureFullscreenMobile(id) {
    if (!this.isMobile() || this.sessions.size <= 1) return;
    const target = id || this.activeId;
    const session = this.sessions.get(target);
    if (!session || !session.tile) return;
    if (session.tile.classList.contains('fullscreen')) return;
    this.toggleFullscreen(target);
  },

  toggleFullscreen(id) {
    const session = this.sessions.get(id);
    if (!session) return;
    const entering = !session.tile.classList.contains('fullscreen');
    session.tile.classList.toggle('fullscreen');
    if (!entering) {
      session.tile.style.height = '';
      this._removeFsTabs(session.tile);
    } else {
      this._renderFsTabs(session.tile);
    }
    this.updateSleepState();
  },

  _renderFsTabs(tile) {
    if (this.sessions.size <= 1) return;
    let tabBar = tile.querySelector('.fs-tab-bar');
    if (!tabBar) {
      tabBar = document.createElement('div');
      tabBar.className = 'fs-tab-bar';
      const header = tile.querySelector('.tile-header');
      const actions = header.querySelector('.tile-actions');
      header.insertBefore(tabBar, actions);
    }
    tabBar.innerHTML = '';
    for (const [sid, s] of this.sessions) {
      const tab = document.createElement('button');
      tab.className = 'fs-tab' + (sid === this.activeId ? ' active' : '') + (s._bellLatched ? ' fs-tab--bell' : '');
      tab.dataset.sessionId = sid;

      if (s.backendBadge) {
        const rbb = document.createElement('span');
        rbb.className = 'fs-tab-badge';
        rbb.style.backgroundColor = s.backendBadge.color;
        rbb.style.color = '#000';
        rbb.style.marginRight = '0';
        rbb.textContent = s.backendBadge.text;
        tab.appendChild(rbb);
      }
      if (s.cwd) {
        const badge = this._getBadgeInfo(s.cwd);
        const badgeEl = document.createElement('span');
        badgeEl.className = 'fs-tab-badge';
        badgeEl.style.backgroundColor = badge.color;
        badgeEl.style.color = '#000';
        badgeEl.textContent = badge.text;
        tab.appendChild(badgeEl);
      }

      const titleEl = document.createElement('span');
      titleEl.className = 'fs-tab-title';
      titleEl.textContent = s.title || `shell #${sid}`;
      tab.appendChild(titleEl);

      tab.addEventListener('click', (e) => {
        if (sid !== this.activeId) this.setActive(sid);
      });

      tabBar.appendChild(tab);
    }
  },

  _removeFsTabs(tile) {
    const tabBar = tile.querySelector('.fs-tab-bar');
    if (tabBar) tabBar.remove();
  },

  _refreshFsTabs() {
    const fsTile = document.querySelector('.shell-tile.fullscreen');
    if (!fsTile) return;
    if (this.sessions.size <= 1) {
      this._removeFsTabs(fsTile);
      return;
    }
    this._renderFsTabs(fsTile);
  },

  _updateFsTabTitle(id, title) {
    const fsTile = document.querySelector('.shell-tile.fullscreen');
    if (!fsTile) return;
    const tab = fsTile.querySelector(`.fs-tab[data-session-id="${id}"] .fs-tab-title`);
    if (tab) tab.textContent = title;
  },

  updateSleepState() {
    const activeSession = this.activeId ? this.sessions.get(this.activeId) : null;
    const fullscreenSessionId = (activeSession && activeSession.tile.classList.contains('fullscreen')) ? this.activeId : null;
    for (const [sid, session] of this.sessions) {
      if (fullscreenSessionId && sid !== fullscreenSessionId) {
        if (!session.isAsleep) { session.isAsleep = true; this.sendWs({ type: 'pause', sid }); }
      } else if (session.isAsleep) {
        session.isAsleep = false; this.sendWs({ type: 'resume', sid });
      }
    }
  },

  updateGrid() {
    window.ShellLayout.updateGrid(this.sessions, this.layoutMode);
  },

  _versionSig(cls) {
    return `<div class="${cls}">Shells v${window.__APP_VERSION__} · <a href="https://socket.cat" target="_blank" rel="noopener">socket.cat</a></div>`;
  },

  showEmptyState() {
    if (document.getElementById('empty-state')) return;
    if (this.sessions.size > 0) return;
    const grid = document.getElementById('shell-grid');
    const es = document.createElement('div');
    es.id = 'empty-state';
    es.innerHTML = `
      <img class="empty-icon" src="${(window.ShellTheme && window.ShellTheme.accent) ? window.ShellTheme.svgDataUrl(window.ShellTheme.accent) : '/icon.svg'}" alt="" width="128" height="128">
      <div class="empty-app-name">Shells</div>
      <button class="empty-new-btn" data-action="new-shell">New Shell</button>
      <button class="empty-new-btn empty-lock-btn" data-action="lock">Lock</button>
      <button class="empty-appearance-btn" data-action="toggle-theme" title="Appearance">◐ Appearance</button>
      <div class="empty-shortcut">alt+n</div>
      ${this._versionSig('empty-sig')}
    `;
    grid.appendChild(es);
    const emptyName = es.querySelector('.empty-app-name');
    if (emptyName) emptyName.textContent = window.ShellTheme?.appName || 'Shells';
  },

  writeActive(data) {
    if (!this.activeId) return false;
    return this.sendWs({ type: 'data', sid: this.activeId, data });
  },

  _getFontSize() {
    if (this._fontSize === null) {
      let v = 14;
      try {
        const s = parseInt(localStorage.getItem('shells-font-size'), 10);
        if (s >= 8 && s <= 32) v = s;
      } catch (_) {}
      this._fontSize = v;
    }
    return this._fontSize;
  },

  // Font-size delta for a Ctrl/Cmd +/-/0 key, or null when it isn't one.
  // Matches the typed character, not the key position, so it works on every
  // layout (+ and - sit elsewhere on ES/DE); Ctrl+_ stays with the shell.
  fontZoomDelta(e) {
    if (!(e.ctrlKey || e.metaKey) || e.altKey) return null;
    if (e.key === '+' || e.key === '=') return 1;
    if (e.key === '-') return -1;
    if (e.key === '0') return 14 - this._getFontSize();
    return null;
  },

  setFontSize(delta) {
    const next = Math.max(8, Math.min(32, this._getFontSize() + delta));
    if (next === this._getFontSize()) return;
    this._fontSize = next;
    try { localStorage.setItem('shells-font-size', String(next)); } catch (_) {}
    this.sessions.forEach((s, sid) => {
      if (s.term) {
        try {
          s.term.options.fontSize = next;
          if (s.fitAddon) {
            s.fitAddon.fit();
          }
        } catch (_) {}
      }
    });
  },

  // WebGL renderer; xterm's built-in DOM renderer is the fallback (no addon:
  // the canvas addon is incompatible with xterm 6). Single implementation
  // shared by mount and setWebglEnabled.
  _loadWebgl(term, fitAddon) {
    const Addon = window.WebglAddon && window.WebglAddon.WebglAddon;
    if (term._webglAddon || !Addon) return;
    try {
      const w = new Addon();
      w.onContextLoss(() => {
        try { w.dispose(); } catch (_) {}
        term._webglAddon = null;
      });
      term.loadAddon(w);
      term._webglAddon = w;
      if (fitAddon) { try { fitAddon.fit(); } catch (_) {} }
      try { term.refresh(0, term.rows - 1); } catch (_) {}
    } catch (e) {
      console.log('[xterm] WebGL2 not available, using DOM renderer:', e && e.message);
      term._webglAddon = null;
    }
  },

  // Suspends or restores the WebGL renderer on every terminal. Disposing the
  // WebGL addon drops the terminal to the DOM renderer (the buffer/scrollback
  // are untouched, just one frame re-render). Used around PWA install, where
  // Chrome's GPU sync with active WebGL contexts can hang the renderer for the
  // whole origin (RESULT_CODE_HUNG).
  setWebglEnabled(enabled) {
    this.sessions.forEach((s) => {
      const term = s.term;
      if (!term) return;
      if (enabled) {
        this._loadWebgl(term, s.fitAddon);
      } else if (term._webglAddon) {
        try { term._webglAddon.dispose(); } catch (_) {}
        term._webglAddon = null;
      }
    });
  },

  next() {
    const ids = Array.from(this.sessions.keys());
    if (ids.length <= 1) return;
    const idx = (ids.indexOf(this.activeId) + 1) % ids.length;
    this.setActive(ids[idx], 'left');
  },

  previous() {
    const ids = Array.from(this.sessions.keys());
    if (ids.length <= 1) return;
    const idx = (ids.indexOf(this.activeId) - 1 + ids.length) % ids.length;
    this.setActive(ids[idx], 'right');
  },

  _showTuiStatus(id, text, type = 'info') {
    const tile = document.getElementById(`tile-${id}`);
    if (!tile) return;
    
    // Hide cmd-bar if it's currently in this tile
    const cmdBar = document.getElementById('cmd-bar');
    if (cmdBar && tile.contains(cmdBar)) {
      cmdBar.style.display = 'none';
    }

    // Remove any existing status bar
    const old = tile.querySelector('.tui-status-bar');
    if (old) old.remove();

    const bar = document.createElement('div');
    bar.className = `tui-status-bar ${type}`;
    bar.textContent = text;
    // Stop propagation so clicking the bar doesn't trigger setActive/focus on the dead terminal
    bar.onmousedown = (e) => e.stopPropagation();
    bar.onclick = (e) => {
      e.stopPropagation();
      this.destroy(id, false);
    };
    tile.appendChild(bar);
  },
});
