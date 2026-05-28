import React, { createContext, useContext, useState, useCallback, useEffect } from 'react';
import { User, UserRole, AuthState, ROLE_PERMISSIONS, Permission } from '../types';
import {
  generateSessionToken,
  generateTOTP,
  verifyTOTP,
  logSecurityEvent,
  checkRateLimit,
  isSessionExpired,
  updateSessionActivity,
  hashPassword,
  verifyPassword,
} from '../utils/security';

interface AuthContextType extends AuthState {
  login: (email: string, password: string) => Promise<{ success: boolean; requires2FA?: boolean; error?: string }>;
  verify2FA: (code: string) => Promise<{ success: boolean; error?: string }>;
  logout: () => void;
  hasPermission: (action: string, resource: string) => boolean;
  pendingTOTP: string | null;
  users: User[];
  createUser: (email: string, name: string, password: string, role: UserRole) => Promise<{ success: boolean; error?: string }>;
  updateUserRole: (userId: string, newRole: UserRole) => Promise<{ success: boolean; error?: string }>;
  deleteUser: (userId: string) => Promise<{ success: boolean; error?: string }>;
  enable2FA: () => string;
  disable2FA: () => void;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

// Simulated user database with hashed passwords
interface StoredUser extends User {
  passwordHash: string;
}

const initialUsers: StoredUser[] = [
  {
    id: '1',
    email: 'admin@phishguard.com',
    name: 'Admin User',
    role: 'admin',
    twoFactorEnabled: true,
    passwordHash: '', // Will be set on init
    createdAt: new Date('2024-01-01'),
    lastLogin: new Date(),
  },
  {
    id: '2',
    email: 'user@example.com',
    name: 'Standard User',
    role: 'user',
    twoFactorEnabled: false,
    passwordHash: '',
    createdAt: new Date('2024-03-01'),
    lastLogin: new Date(),
  },
];

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [authState, setAuthState] = useState<AuthState>({
    user: null,
    isAuthenticated: false,
    requires2FA: false,
    sessionToken: null,
    sessionExpiry: null,
  });

  const [users, setUsers] = useState<StoredUser[]>([]);
  const [pendingUser, setPendingUser] = useState<StoredUser | null>(null);
  const [pendingTOTP, setPendingTOTP] = useState<string | null>(null);
  const [initialized, setInitialized] = useState(false);

  // Initialize users with hashed passwords
  useEffect(() => {
    const initUsers = async () => {
      const hashedUsers = await Promise.all(
        initialUsers.map(async (user) => ({
          ...user,
          passwordHash: await hashPassword('Password123!'),
        }))
      );
      setUsers(hashedUsers);
      setInitialized(true);
    };
    initUsers();
  }, []);

  // Session timeout check
  useEffect(() => {
    const interval = setInterval(() => {
      if (authState.isAuthenticated && isSessionExpired()) {
        logSecurityEvent('logout', 'Session expired due to inactivity', true, authState.user?.id);
        setAuthState({
          user: null,
          isAuthenticated: false,
          requires2FA: false,
          sessionToken: null,
          sessionExpiry: null,
        });
      }
    }, 60000); // Check every minute

    return () => clearInterval(interval);
  }, [authState.isAuthenticated, authState.user?.id]);

  const login = useCallback(async (email: string, password: string) => {
    // Rate limiting check
    const rateLimitKey = `login_${email}`;
    const rateLimit = checkRateLimit(rateLimitKey, {
      maxRequests: 5,
      windowMs: 300000, // 5 minutes
      blockDurationMs: 900000, // 15 minutes
    });

    if (!rateLimit.allowed) {
      logSecurityEvent('rate_limit_exceeded', `Login rate limit exceeded for ${email}`, false, undefined, 'high');
      return {
        success: false,
        error: `Too many login attempts. Please try again in ${Math.ceil(rateLimit.resetTime / 60000)} minutes.`,
      };
    }

    // Find user
    const user = users.find((u) => u.email.toLowerCase() === email.toLowerCase());

    if (!user) {
      logSecurityEvent('login_failed', `Login attempt for non-existent user: ${email}`, false, undefined, 'medium');
      return { success: false, error: 'Invalid email or password' };
    }

    // Verify password
    const passwordValid = await verifyPassword(password, user.passwordHash);
    if (!passwordValid) {
      logSecurityEvent('login_failed', `Invalid password for user: ${email}`, false, user.id, 'medium');
      return { success: false, error: 'Invalid email or password' };
    }

    // Check if 2FA is required
    if (user.twoFactorEnabled) {
      const totp = generateTOTP();
      setPendingUser(user);
      setPendingTOTP(totp);
      
      logSecurityEvent('2fa_attempt', `2FA required for user: ${email}`, true, user.id);
      
      // In production, send TOTP via email/SMS
      console.log(`[DEMO] 2FA Code for ${email}: ${totp}`);
      
      setAuthState((prev) => ({ ...prev, requires2FA: true }));
      return { success: true, requires2FA: true };
    }

    // Complete login without 2FA
    const sessionToken = generateSessionToken();
    const sessionExpiry = new Date(Date.now() + 30 * 60 * 1000); // 30 minutes

    user.lastLogin = new Date();
    updateSessionActivity();

    logSecurityEvent('login_success', `User logged in: ${email}`, true, user.id);

    setAuthState({
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role,
        twoFactorEnabled: user.twoFactorEnabled,
        createdAt: user.createdAt,
        lastLogin: user.lastLogin,
      },
      isAuthenticated: true,
      requires2FA: false,
      sessionToken,
      sessionExpiry,
    });

    return { success: true };
  }, [users]);

  const verify2FA = useCallback(async (code: string) => {
    if (!pendingUser || !pendingTOTP) {
      return { success: false, error: 'No pending 2FA verification' };
    }

    // Rate limiting for 2FA attempts
    const rateLimitKey = `2fa_${pendingUser.email}`;
    const rateLimit = checkRateLimit(rateLimitKey, {
      maxRequests: 3,
      windowMs: 300000,
      blockDurationMs: 900000,
    });

    if (!rateLimit.allowed) {
      logSecurityEvent('rate_limit_exceeded', `2FA rate limit exceeded for ${pendingUser.email}`, false, pendingUser.id, 'high');
      setPendingUser(null);
      setPendingTOTP(null);
      setAuthState((prev) => ({ ...prev, requires2FA: false }));
      return {
        success: false,
        error: 'Too many 2FA attempts. Please login again.',
      };
    }

    if (!verifyTOTP(code, pendingTOTP)) {
      logSecurityEvent('2fa_failed', `Invalid 2FA code for ${pendingUser.email}`, false, pendingUser.id, 'medium');
      return { success: false, error: 'Invalid verification code' };
    }

    // Complete login
    const sessionToken = generateSessionToken();
    const sessionExpiry = new Date(Date.now() + 30 * 60 * 1000);

    pendingUser.lastLogin = new Date();
    updateSessionActivity();

    logSecurityEvent('2fa_success', `2FA verified for ${pendingUser.email}`, true, pendingUser.id);
    logSecurityEvent('login_success', `User logged in with 2FA: ${pendingUser.email}`, true, pendingUser.id);

    setAuthState({
      user: {
        id: pendingUser.id,
        email: pendingUser.email,
        name: pendingUser.name,
        role: pendingUser.role,
        twoFactorEnabled: pendingUser.twoFactorEnabled,
        createdAt: pendingUser.createdAt,
        lastLogin: pendingUser.lastLogin,
      },
      isAuthenticated: true,
      requires2FA: false,
      sessionToken,
      sessionExpiry,
    });

    setPendingUser(null);
    setPendingTOTP(null);

    return { success: true };
  }, [pendingUser, pendingTOTP]);

  const logout = useCallback(() => {
    if (authState.user) {
      logSecurityEvent('logout', `User logged out: ${authState.user.email}`, true, authState.user.id);
    }
    
    setAuthState({
      user: null,
      isAuthenticated: false,
      requires2FA: false,
      sessionToken: null,
      sessionExpiry: null,
    });
    setPendingUser(null);
    setPendingTOTP(null);
  }, [authState.user]);

  const hasPermission = useCallback((action: string, resource: string): boolean => {
    if (!authState.user) return false;
    
    const permissions = ROLE_PERMISSIONS[authState.user.role];
    return permissions.some(
      (p: Permission) => p.action === action && p.resource === resource
    );
  }, [authState.user]);

  const createUser = useCallback(async (
    email: string,
    name: string,
    password: string,
    role: UserRole
  ) => {
    if (!authState.user || authState.user.role !== 'admin') {
      return { success: false, error: 'Unauthorized' };
    }

    if (users.some((u) => u.email.toLowerCase() === email.toLowerCase())) {
      return { success: false, error: 'Email already exists' };
    }

    const passwordHash = await hashPassword(password);
    const newUser: StoredUser = {
      id: crypto.randomUUID(),
      email,
      name,
      role,
      twoFactorEnabled: false,
      passwordHash,
      createdAt: new Date(),
      lastLogin: new Date(),
    };

    setUsers((prev) => [...prev, newUser]);
    logSecurityEvent('account_created', `User created: ${email} with role ${role}`, true, authState.user.id);

    return { success: true };
  }, [authState.user, users]);

  const updateUserRole = useCallback(async (userId: string, newRole: UserRole) => {
    if (!authState.user || authState.user.role !== 'admin') {
      return { success: false, error: 'Unauthorized' };
    }

    const userIndex = users.findIndex((u) => u.id === userId);
    if (userIndex === -1) {
      return { success: false, error: 'User not found' };
    }

    const updatedUsers = [...users];
    const oldRole = updatedUsers[userIndex].role;
    updatedUsers[userIndex].role = newRole;
    setUsers(updatedUsers);

    logSecurityEvent(
      'role_change',
      `User ${updatedUsers[userIndex].email} role changed from ${oldRole} to ${newRole}`,
      true,
      authState.user.id
    );

    return { success: true };
  }, [authState.user, users]);

  const deleteUser = useCallback(async (userId: string) => {
    if (!authState.user || authState.user.role !== 'admin') {
      return { success: false, error: 'Unauthorized' };
    }

    if (userId === authState.user.id) {
      return { success: false, error: 'Cannot delete your own account' };
    }

    const user = users.find((u) => u.id === userId);
    if (!user) {
      return { success: false, error: 'User not found' };
    }

    setUsers((prev) => prev.filter((u) => u.id !== userId));
    logSecurityEvent('account_created', `User deleted: ${user.email}`, true, authState.user.id);

    return { success: true };
  }, [authState.user, users]);

  const enable2FA = useCallback(() => {
    if (!authState.user) return '';
    
    const secret = generateTOTP();
    
    setUsers((prev) =>
      prev.map((u) =>
        u.id === authState.user!.id ? { ...u, twoFactorEnabled: true } : u
      )
    );
    
    setAuthState((prev) => ({
      ...prev,
      user: prev.user ? { ...prev.user, twoFactorEnabled: true } : null,
    }));

    logSecurityEvent('2fa_attempt', `2FA enabled for ${authState.user.email}`, true, authState.user.id);

    return secret;
  }, [authState.user]);

  const disable2FA = useCallback(() => {
    if (!authState.user) return;
    
    setUsers((prev) =>
      prev.map((u) =>
        u.id === authState.user!.id ? { ...u, twoFactorEnabled: false } : u
      )
    );
    
    setAuthState((prev) => ({
      ...prev,
      user: prev.user ? { ...prev.user, twoFactorEnabled: false } : null,
    }));

    logSecurityEvent('2fa_attempt', `2FA disabled for ${authState.user.email}`, true, authState.user.id);
  }, [authState.user]);

  if (!initialized) {
    return <div className="min-h-screen flex items-center justify-center bg-slate-900">
      <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-500"></div>
    </div>;
  }

  return (
    <AuthContext.Provider
      value={{
        ...authState,
        login,
        verify2FA,
        logout,
        hasPermission,
        pendingTOTP,
        users: users.map(({ passwordHash, ...u }) => u),
        createUser,
        updateUserRole,
        deleteUser,
        enable2FA,
        disable2FA,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = (): AuthContextType => {
  const context = useContext(AuthContext);
  if (context === undefined) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
