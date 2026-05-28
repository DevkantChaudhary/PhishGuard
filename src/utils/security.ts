import DOMPurify from 'dompurify';
import { RateLimitConfig, RateLimitState, SecurityLog, SecurityAction } from '../types';

// ============================================
// INPUT VALIDATION & SANITIZATION
// ============================================

/**
 * Sanitize HTML input to prevent XSS attacks
 */
export const sanitizeHTML = (input: string): string => {
  return DOMPurify.sanitize(input, {
    ALLOWED_TAGS: [], // Remove all HTML tags
    ALLOWED_ATTR: [],
  });
};

/**
 * Sanitize URL input
 */
export const sanitizeURL = (url: string): string => {
  const sanitized = sanitizeHTML(url.trim());
  // Remove javascript: and data: protocols
  if (sanitized.toLowerCase().startsWith('javascript:') || 
      sanitized.toLowerCase().startsWith('data:')) {
    return '';
  }
  return sanitized;
};

/**
 * Validate email format
 */
export const validateEmail = (email: string): boolean => {
  const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
  return emailRegex.test(email);
};

/**
 * Validate URL format
 */
export const validateURL = (url: string): boolean => {
  try {
    const parsed = new URL(url);
    return ['http:', 'https:'].includes(parsed.protocol);
  } catch {
    return false;
  }
};

/**
 * Validate password strength
 */
export const validatePassword = (password: string): { valid: boolean; errors: string[] } => {
  const errors: string[] = [];
  
  if (password.length < 12) {
    errors.push('Password must be at least 12 characters long');
  }
  if (!/[A-Z]/.test(password)) {
    errors.push('Password must contain at least one uppercase letter');
  }
  if (!/[a-z]/.test(password)) {
    errors.push('Password must contain at least one lowercase letter');
  }
  if (!/[0-9]/.test(password)) {
    errors.push('Password must contain at least one number');
  }
  if (!/[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password)) {
    errors.push('Password must contain at least one special character');
  }
  
  return { valid: errors.length === 0, errors };
};

/**
 * Escape special regex characters
 */
export const escapeRegex = (str: string): string => {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
};

// ============================================
// RATE LIMITING
// ============================================

const rateLimitStates = new Map<string, RateLimitState>();

export const defaultRateLimitConfig: RateLimitConfig = {
  maxRequests: 10,
  windowMs: 60000, // 1 minute
  blockDurationMs: 300000, // 5 minutes
};

/**
 * Check if a request is rate limited
 */
export const checkRateLimit = (
  key: string,
  config: RateLimitConfig = defaultRateLimitConfig
): { allowed: boolean; remainingRequests: number; resetTime: number } => {
  const now = Date.now();
  let state = rateLimitStates.get(key);

  // Check if currently blocked
  if (state?.isBlocked && state.blockedUntil && state.blockedUntil > now) {
    return {
      allowed: false,
      remainingRequests: 0,
      resetTime: state.blockedUntil - now,
    };
  }

  // Initialize or reset state
  if (!state || now - state.windowStart > config.windowMs) {
    state = {
      requests: 0,
      windowStart: now,
      isBlocked: false,
    };
  }

  // Increment request count
  state.requests++;

  // Check if limit exceeded
  if (state.requests > config.maxRequests) {
    state.isBlocked = true;
    state.blockedUntil = now + config.blockDurationMs;
    rateLimitStates.set(key, state);
    return {
      allowed: false,
      remainingRequests: 0,
      resetTime: config.blockDurationMs,
    };
  }

  rateLimitStates.set(key, state);
  return {
    allowed: true,
    remainingRequests: config.maxRequests - state.requests,
    resetTime: config.windowMs - (now - state.windowStart),
  };
};

/**
 * Reset rate limit for a key
 */
export const resetRateLimit = (key: string): void => {
  rateLimitStates.delete(key);
};

// ============================================
// SECURITY LOGGING
// ============================================

const securityLogs: SecurityLog[] = [];

/**
 * Log a security event
 */
export const logSecurityEvent = (
  action: SecurityAction,
  details: string,
  success: boolean,
  userId?: string,
  riskLevel: 'low' | 'medium' | 'high' | 'critical' = 'low'
): SecurityLog => {
  const log: SecurityLog = {
    id: crypto.randomUUID(),
    timestamp: new Date(),
    userId,
    action,
    details,
    ipAddress: '127.0.0.1', // In real app, get from request
    userAgent: navigator.userAgent,
    success,
    riskLevel,
  };

  securityLogs.unshift(log);

  // Keep only last 1000 logs
  if (securityLogs.length > 1000) {
    securityLogs.pop();
  }

  // Console log for monitoring (in production, send to SIEM)
  const logLevel = riskLevel === 'critical' || riskLevel === 'high' ? 'warn' : 'info';
  console[logLevel](`[SECURITY] ${action}: ${details}`, { userId, success, riskLevel });

  return log;
};

/**
 * Get security logs
 */
export const getSecurityLogs = (
  filter?: {
    userId?: string;
    action?: SecurityAction;
    riskLevel?: string;
    startDate?: Date;
    endDate?: Date;
  },
  limit: number = 100
): SecurityLog[] => {
  let filtered = [...securityLogs];

  if (filter) {
    if (filter.userId) {
      filtered = filtered.filter(log => log.userId === filter.userId);
    }
    if (filter.action) {
      filtered = filtered.filter(log => log.action === filter.action);
    }
    if (filter.riskLevel) {
      filtered = filtered.filter(log => log.riskLevel === filter.riskLevel);
    }
    if (filter.startDate) {
      filtered = filtered.filter(log => log.timestamp >= filter.startDate!);
    }
    if (filter.endDate) {
      filtered = filtered.filter(log => log.timestamp <= filter.endDate!);
    }
  }

  return filtered.slice(0, limit);
};

// ============================================
// CSRF TOKEN MANAGEMENT
// ============================================

let csrfToken: string | null = null;

/**
 * Generate a CSRF token
 */
export const generateCSRFToken = (): string => {
  const array = new Uint8Array(32);
  crypto.getRandomValues(array);
  csrfToken = Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('');
  return csrfToken;
};

/**
 * Validate a CSRF token
 */
export const validateCSRFToken = (token: string): boolean => {
  if (!csrfToken || !token) return false;
  // Constant-time comparison to prevent timing attacks
  if (token.length !== csrfToken.length) return false;
  let result = 0;
  for (let i = 0; i < token.length; i++) {
    result |= token.charCodeAt(i) ^ csrfToken.charCodeAt(i);
  }
  return result === 0;
};

// ============================================
// SESSION MANAGEMENT
// ============================================

const SESSION_TIMEOUT = 30 * 60 * 1000; // 30 minutes
let sessionActivity: number = Date.now();

/**
 * Update session activity timestamp
 */
export const updateSessionActivity = (): void => {
  sessionActivity = Date.now();
};

/**
 * Check if session is expired
 */
export const isSessionExpired = (): boolean => {
  return Date.now() - sessionActivity > SESSION_TIMEOUT;
};

/**
 * Generate a secure session token
 */
export const generateSessionToken = (): string => {
  const array = new Uint8Array(64);
  crypto.getRandomValues(array);
  return Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('');
};

// ============================================
// PASSWORD HASHING (Simulated - use bcrypt in production)
// ============================================

/**
 * Hash a password (simulation - in production use bcrypt/argon2)
 */
export const hashPassword = async (password: string): Promise<string> => {
  const encoder = new TextEncoder();
  const data = encoder.encode(password + 'secure-salt-here');
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
};

/**
 * Verify a password against a hash
 */
export const verifyPassword = async (password: string, hash: string): Promise<boolean> => {
  const passwordHash = await hashPassword(password);
  // Constant-time comparison
  if (passwordHash.length !== hash.length) return false;
  let result = 0;
  for (let i = 0; i < passwordHash.length; i++) {
    result |= passwordHash.charCodeAt(i) ^ hash.charCodeAt(i);
  }
  return result === 0;
};

// ============================================
// 2FA TOTP SIMULATION
// ============================================

/**
 * Generate a TOTP code (simulated)
 */
export const generateTOTP = (): string => {
  // In production, use a proper TOTP library
  return Math.floor(100000 + Math.random() * 900000).toString();
};

/**
 * Verify a TOTP code (simulated)
 */
export const verifyTOTP = (code: string, expectedCode: string): boolean => {
  if (code.length !== 6 || expectedCode.length !== 6) return false;
  // Constant-time comparison
  let result = 0;
  for (let i = 0; i < code.length; i++) {
    result |= code.charCodeAt(i) ^ expectedCode.charCodeAt(i);
  }
  return result === 0;
};

// ============================================
// SECURE RANDOM UTILS
// ============================================

/**
 * Generate a secure random string
 */
export const generateSecureRandom = (length: number = 32): string => {
  const array = new Uint8Array(length);
  crypto.getRandomValues(array);
  return Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('').slice(0, length);
};
