/* ═══════════════════════════════════════════════════════════════
   SecureAuth — auth.js
   Core authentication module.
   Stores users and session in localStorage (demo purposes).
   ═══════════════════════════════════════════════════════════════ */

const Auth = (() => {

  // ── Storage keys ──────────────────────────────────────────────
  const USERS_KEY   = 'secureauth_users';
  const SESSION_KEY = 'secureauth_session';

  // ── Helpers ───────────────────────────────────────────────────

  /** Read all registered users from storage. */
  function getUsers() {
    try {
      return JSON.parse(localStorage.getItem(USERS_KEY)) || [];
    } catch {
      return [];
    }
  }

  /** Persist the users array. */
  function saveUsers(users) {
    localStorage.setItem(USERS_KEY, JSON.stringify(users));
  }

  /**
   * Minimal password hashing via djb2 (demo only).
   * In production use bcrypt / Argon2 on the server side.
   */
  function hashPassword(password) {
    let hash = 5381;
    for (let i = 0; i < password.length; i++) {
      hash = (hash << 5) + hash + password.charCodeAt(i);
      hash |= 0; // keep 32-bit int
    }
    return hash.toString(16);
  }

  // ── Public API ────────────────────────────────────────────────

  /**
   * Register a new user.
   * @param {{ name: string, email: string, password: string }} data
   * @returns {{ success: boolean, message?: string }}
   */
  function register({ name, email, password }) {
    const users = getUsers();
    const normalizedEmail = email.toLowerCase().trim();

    if (users.find(u => u.email === normalizedEmail)) {
      return { success: false, message: 'An account with this email already exists.' };
    }

    const newUser = {
      id:           crypto.randomUUID ? crypto.randomUUID() : Date.now().toString(36),
      name:         name.trim(),
      email:        normalizedEmail,
      passwordHash: hashPassword(password),
      createdAt:    new Date().toISOString(),
    };

    users.push(newUser);
    saveUsers(users);

    return { success: true };
  }

  /**
   * Log in an existing user.
   * @param {string} email
   * @param {string} password
   * @returns {{ success: boolean, message?: string }}
   */
  function login(email, password) {
    const users = getUsers();
    const normalizedEmail = email.toLowerCase().trim();
    const user = users.find(u => u.email === normalizedEmail);

    if (!user) {
      return { success: false, message: 'No account found with that email address.' };
    }

    if (user.passwordHash !== hashPassword(password)) {
      return { success: false, message: 'Incorrect password. Please try again.' };
    }

    // Create session (expires in 24 hours)
    const session = {
      userId:    user.id,
      name:      user.name,
      email:     user.email,
      expiresAt: Date.now() + 24 * 60 * 60 * 1000,
    };
    localStorage.setItem(SESSION_KEY, JSON.stringify(session));

    return { success: true };
  }

  /**
   * Log out the current user by clearing the session.
   */
  function logout() {
    localStorage.removeItem(SESSION_KEY);
    window.location.href = 'index.html';
  }

  /**
   * Check whether a valid (non-expired) session exists.
   * @returns {boolean}
   */
  function isLoggedIn() {
    try {
      const session = JSON.parse(localStorage.getItem(SESSION_KEY));
      if (!session) return false;
      if (Date.now() > session.expiresAt) {
        localStorage.removeItem(SESSION_KEY);
        return false;
      }
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Return the current session user data (or null).
   * @returns {{ userId: string, name: string, email: string, expiresAt: number } | null}
   */
  function getCurrentUser() {
    if (!isLoggedIn()) return null;
    try {
      return JSON.parse(localStorage.getItem(SESSION_KEY));
    } catch {
      return null;
    }
  }

  /**
   * Return total registered user count.
   * @returns {number}
   */
  function getUserCount() {
    return getUsers().length;
  }

  // ── Expose ────────────────────────────────────────────────────
  return { register, login, logout, isLoggedIn, getCurrentUser, getUserCount };

})();
