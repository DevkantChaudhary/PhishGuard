// User and Authentication Types
export type UserRole = 'admin' | 'user';

export interface User {
  id: string;
  email: string;
  name: string;
  role: UserRole;
  twoFactorEnabled: boolean;
  createdAt: Date;
  lastLogin: Date;
}

export interface AuthState {
  user: User | null;
  isAuthenticated: boolean;
  requires2FA: boolean;
  sessionToken: string | null;
  sessionExpiry: Date | null;
}

// URL Analysis Types
export interface URLAnalysisResult {
  url: string;
  isPhishing: boolean;
  riskScore: number; // 0-100
  indicators: PhishingIndicator[];
  domainInfo: DomainInfo;
  sandboxResult?: SandboxResult;
  aiExplanation?: string;
  analyzedAt: Date;
}

export interface PhishingIndicator {
  type: 'critical' | 'warning' | 'info';
  category: string;
  description: string;
  weight: number;
}

export interface DomainInfo {
  domain: string;
  registrationDate?: string;
  expirationDate?: string;
  registrar?: string;
  isNewDomain: boolean;
  isSuspiciousTLD: boolean;
  hasSSL: boolean;
  sslValid: boolean;
  ipAddress?: string;
  reputation: 'good' | 'neutral' | 'suspicious' | 'malicious';
}

export interface SandboxResult {
  screenshotUrl?: string;
  redirectChain: string[];
  formsDetected: number;
  passwordFieldsDetected: number;
  externalScripts: number;
  iframesDetected: number;
  suspiciousElements: string[];
}

// Email Analysis Types
export interface EmailAnalysisResult {
  subject: string;
  from: string;
  isPhishing: boolean;
  riskScore: number;
  indicators: PhishingIndicator[];
  headerAnalysis: EmailHeaderAnalysis;
  contentAnalysis: EmailContentAnalysis;
  aiExplanation?: string;
  analyzedAt: Date;
}

export interface EmailHeaderAnalysis {
  fromAddress: string;
  replyTo?: string;
  returnPath?: string;
  receivedHeaders: string[];
  spfResult: 'pass' | 'fail' | 'neutral' | 'none';
  dkimResult: 'pass' | 'fail' | 'neutral' | 'none';
  dmarcResult: 'pass' | 'fail' | 'neutral' | 'none';
  isSpoofed: boolean;
  spoofingIndicators: string[];
}

export interface EmailContentAnalysis {
  hasUrgentLanguage: boolean;
  urgentPhrases: string[];
  hasLinks: boolean;
  linkCount: number;
  suspiciousLinks: string[];
  hasAttachments: boolean;
  attachmentTypes: string[];
  grammarScore: number;
  sentimentScore: number;
}

// Security Logging Types
export interface SecurityLog {
  id: string;
  timestamp: Date;
  userId?: string;
  action: SecurityAction;
  details: string;
  ipAddress: string;
  userAgent: string;
  success: boolean;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
}

export type SecurityAction = 
  | 'login_attempt'
  | 'login_success'
  | 'login_failed'
  | '2fa_attempt'
  | '2fa_success'
  | '2fa_failed'
  | 'logout'
  | 'url_analysis'
  | 'email_analysis'
  | 'role_change'
  | 'account_created'
  | 'account_locked'
  | 'rate_limit_exceeded'
  | 'suspicious_activity';

// Rate Limiting Types
export interface RateLimitConfig {
  maxRequests: number;
  windowMs: number;
  blockDurationMs: number;
}

export interface RateLimitState {
  requests: number;
  windowStart: number;
  isBlocked: boolean;
  blockedUntil?: number;
}

// Dashboard Types
export interface DashboardStats {
  totalAnalyses: number;
  phishingDetected: number;
  urlsAnalyzed: number;
  emailsAnalyzed: number;
  averageRiskScore: number;
  recentAnalyses: (URLAnalysisResult | EmailAnalysisResult)[];
}

// RBAC Permissions
export interface Permission {
  action: string;
  resource: string;
}

export const ROLE_PERMISSIONS: Record<UserRole, Permission[]> = {
  admin: [
    { action: 'read', resource: 'users' },
    { action: 'write', resource: 'users' },
    { action: 'delete', resource: 'users' },
    { action: 'read', resource: 'logs' },
    { action: 'analyze', resource: 'url' },
    { action: 'analyze', resource: 'email' },
    { action: 'read', resource: 'reports' },
    { action: 'write', resource: 'reports' },
    { action: 'manage', resource: 'system' },
  ],

  user: [
    { action: 'analyze', resource: 'url' },
    { action: 'analyze', resource: 'email' },
    { action: 'read', resource: 'reports' },
  ],
};
