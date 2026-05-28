import React, { useState } from 'react';
import {
  Mail,
  Search,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Info,
  Shield,
  Clock,
  Loader2,
  Bot,
  Link,
  Paperclip,
  User,
  FileText,
} from 'lucide-react';
import { EmailAnalysisResult } from '../types';
import { analyzeEmail } from '../utils/phishingAnalysis';
import { sanitizeHTML, checkRateLimit, logSecurityEvent } from '../utils/security';
import { useAuth } from '../context/AuthContext';
import { useScanHistory } from '../context/ScanHistoryContext';

export const EmailAnalyzer: React.FC = () => {
  const { user } = useAuth();
  const { addScan } = useScanHistory();
  const [subject, setSubject] = useState('');
  const [from, setFrom] = useState('');
  const [body, setBody] = useState('');
  const [headers, setHeaders] = useState('');
  const [showHeaders, setShowHeaders] = useState(false);
  const [result, setResult] = useState<EmailAnalysisResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [showAIExplanation, setShowAIExplanation] = useState(false);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setResult(null);

    // Rate limiting
    const rateLimitKey = `email_analysis_${user?.id}`;
    const rateLimit = checkRateLimit(rateLimitKey, {
      maxRequests: 15,
      windowMs: 60000,
      blockDurationMs: 300000,
    });

    if (!rateLimit.allowed) {
      setError(`Rate limit exceeded. Please wait ${Math.ceil(rateLimit.resetTime / 1000)} seconds.`);
      logSecurityEvent('rate_limit_exceeded', 'Email analysis rate limit', false, user?.id, 'medium');
      return;
    }

    // Validate inputs
    if (!subject.trim() || !from.trim() || !body.trim()) {
      setError('Please fill in all required fields');
      return;
    }

    // Sanitize inputs
    const sanitizedSubject = sanitizeHTML(subject.trim());
    const sanitizedFrom = sanitizeHTML(from.trim());
    const sanitizedBody = sanitizeHTML(body.trim());
    const sanitizedHeaders = sanitizeHTML(headers.trim());

    setLoading(true);
    logSecurityEvent('email_analysis', `Analyzing email from: ${sanitizedFrom}`, true, user?.id);

    try {
      const analysisResult = await analyzeEmail(
        sanitizedSubject,
        sanitizedFrom,
        sanitizedBody,
        sanitizedHeaders || undefined
      );
      setResult(analysisResult);
      setShowAIExplanation(false);

      addScan({
        type: 'email',
        target: sanitizedFrom,
        riskScore: analysisResult.riskScore,
        isPhishing: analysisResult.isPhishing,
        analyzedAt: analysisResult.analyzedAt,
        analyzedBy: user?.email || 'unknown',
        analyzerName: user?.name || 'Unknown User',
      });
    } catch (err) {
      setError('An error occurred while analyzing the email. Please try again.');
      logSecurityEvent('email_analysis', `Email analysis failed`, false, user?.id, 'low');
    } finally {
      setLoading(false);
    }
  };

  const loadSamplePhishing = () => {
    setSubject('URGENT: Your Account Will Be Suspended - Verify Now!');
    setFrom('security@paypa1-secure.com');
    setBody(`Dear Valued Customer,

We have detected unusual activity on your account that requires immediate attention. Your account access has been temporarily limited until you verify your information.

To restore full access to your account, please click the link below and confirm your identity:

https://paypa1-secure.xyz/verify-account?user=12345

You must verify your account within 24 hours or your account will be permanently suspended and all funds will be frozen.

Please update your password and credit card information immediately.

This is an automated security alert to protect your account.

Best regards,
PayPal Security Team

IMPORTANT: Never share your password or PIN with anyone.`);
    setHeaders(`From: security@paypa1-secure.com
Reply-To: no-reply@suspicious-domain.xyz
Return-Path: <bounce@different-server.net>
Received: from unknown.server.xyz (192.168.1.100)
Subject: URGENT: Your Account Will Be Suspended - Verify Now!
Date: ${new Date().toUTCString()}`);
    setShowHeaders(true);
  };

  const loadSampleLegitimate = () => {
    setSubject('Your Monthly Statement is Ready');
    setFrom('notifications@bankofamerica.com');
    setBody(`Hello,

Your monthly account statement for November 2024 is now available.

To view your statement, please log in to your account at https://www.bankofamerica.com/statements

If you have any questions, please contact us at 1-800-432-1000.

Thank you for banking with us.

Bank of America
Member FDIC`);
    setHeaders(`From: notifications@bankofamerica.com
Reply-To: notifications@bankofamerica.com
Return-Path: <notifications@bankofamerica.com>
Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass
Date: ${new Date().toUTCString()}`);
    setShowHeaders(true);
  };

  const getRiskColor = (score: number) => {
    if (score >= 70) return 'text-red-400';
    if (score >= 50) return 'text-orange-400';
    if (score >= 25) return 'text-yellow-400';
    return 'text-green-400';
  };

  const getRiskBg = (score: number) => {
    if (score >= 70) return 'bg-red-500/20 border-red-500/50';
    if (score >= 50) return 'bg-orange-500/20 border-orange-500/50';
    if (score >= 25) return 'bg-yellow-500/20 border-yellow-500/50';
    return 'bg-green-500/20 border-green-500/50';
  };

  const getIndicatorIcon = (type: string) => {
    switch (type) {
      case 'critical':
        return <XCircle className="w-5 h-5 text-red-400" />;
      case 'warning':
        return <AlertTriangle className="w-5 h-5 text-yellow-400" />;
      default:
        return <Info className="w-5 h-5 text-blue-400" />;
    }
  };

  const getAuthResultBadge = (result: string) => {
    const colors = {
      pass: 'bg-green-500/20 text-green-400 border-green-500/30',
      fail: 'bg-red-500/20 text-red-400 border-red-500/30',
      neutral: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
      none: 'bg-slate-500/20 text-slate-400 border-slate-500/30',
    };
    return colors[result as keyof typeof colors] || colors.none;
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-3 bg-purple-500/20 rounded-xl">
            <Mail className="w-6 h-6 text-purple-400" />
          </div>
          <div>
            <h2 className="text-xl font-bold text-white">Email Analyzer</h2>
            <p className="text-slate-400 text-sm">Analyze emails for phishing and spoofing indicators</p>
          </div>
        </div>
        <div className="flex gap-2">
          <button
            onClick={loadSamplePhishing}
            className="px-3 py-2 text-sm bg-red-500/20 text-red-400 rounded-lg hover:bg-red-500/30 transition-colors"
          >
            Load Phishing Sample
          </button>
          <button
            onClick={loadSampleLegitimate}
            className="px-3 py-2 text-sm bg-green-500/20 text-green-400 rounded-lg hover:bg-green-500/30 transition-colors"
          >
            Load Legitimate Sample
          </button>
        </div>
      </div>

      {/* Input Form */}
      <form onSubmit={handleAnalyze} className="space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-sm font-medium text-slate-300 mb-2">
              From Address *
            </label>
            <div className="relative">
              <User className="absolute left-3 top-1/2 transform -translate-y-1/2 text-slate-400 w-5 h-5" />
              <input
                type="text"
                value={from}
                onChange={(e) => setFrom(e.target.value)}
                placeholder="sender@example.com"
                className="w-full pl-10 pr-4 py-3 bg-slate-800/50 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-purple-500 focus:border-transparent transition-all"
              />
            </div>
          </div>
          <div>
            <label className="block text-sm font-medium text-slate-300 mb-2">
              Subject *
            </label>
            <div className="relative">
              <FileText className="absolute left-3 top-1/2 transform -translate-y-1/2 text-slate-400 w-5 h-5" />
              <input
                type="text"
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
                placeholder="Email subject line"
                className="w-full pl-10 pr-4 py-3 bg-slate-800/50 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-purple-500 focus:border-transparent transition-all"
              />
            </div>
          </div>
        </div>

        <div>
          <label className="block text-sm font-medium text-slate-300 mb-2">
            Email Body *
          </label>
          <textarea
            value={body}
            onChange={(e) => setBody(e.target.value)}
            placeholder="Paste the email content here..."
            rows={8}
            className="w-full px-4 py-3 bg-slate-800/50 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-purple-500 focus:border-transparent transition-all resize-none"
          />
        </div>

        <div>
          <button
            type="button"
            onClick={() => setShowHeaders(!showHeaders)}
            className="text-sm text-purple-400 hover:text-purple-300 flex items-center gap-2 mb-2"
          >
            <span>{showHeaders ? '▼' : '▶'}</span>
            Advanced: Email Headers (Optional)
          </button>
          {showHeaders && (
            <textarea
              value={headers}
              onChange={(e) => setHeaders(e.target.value)}
              placeholder="Paste raw email headers here for advanced spoofing detection..."
              rows={6}
              className="w-full px-4 py-3 bg-slate-800/50 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-purple-500 focus:border-transparent transition-all resize-none font-mono text-sm"
            />
          )}
        </div>

        {error && (
          <div className="flex items-center gap-2 text-red-400 bg-red-400/10 px-4 py-3 rounded-lg">
            <AlertTriangle className="w-5 h-5 flex-shrink-0" />
            <span className="text-sm">{error}</span>
          </div>
        )}

        <button
          type="submit"
          disabled={loading || !subject.trim() || !from.trim() || !body.trim()}
          className="w-full py-4 px-6 bg-gradient-to-r from-purple-500 to-pink-600 text-white font-semibold rounded-xl hover:from-purple-600 hover:to-pink-700 focus:outline-none focus:ring-2 focus:ring-purple-500 focus:ring-offset-2 focus:ring-offset-slate-900 disabled:opacity-50 disabled:cursor-not-allowed transition-all flex items-center justify-center gap-2"
        >
          {loading ? (
            <>
              <Loader2 className="w-5 h-5 animate-spin" />
              Analyzing...
            </>
          ) : (
            <>
              <Search className="w-5 h-5" />
              Analyze Email
            </>
          )}
        </button>
      </form>

      {/* Results */}
      {result && (
        <div className="space-y-6 animate-in fade-in duration-500">
          {/* Risk Score Card */}
          <div className={`p-6 rounded-xl border ${getRiskBg(result.riskScore)}`}>
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-3">
                {result.isPhishing ? (
                  <div className="p-2 bg-red-500/30 rounded-lg">
                    <AlertTriangle className="w-6 h-6 text-red-400" />
                  </div>
                ) : (
                  <div className="p-2 bg-green-500/30 rounded-lg">
                    <CheckCircle className="w-6 h-6 text-green-400" />
                  </div>
                )}
                <div>
                  <h3 className="text-lg font-bold text-white">
                    {result.isPhishing ? 'Potential Phishing Email' : 'Email Appears Legitimate'}
                  </h3>
                  <p className="text-slate-400 text-sm">From: {result.from}</p>
                </div>
              </div>
              <div className="text-right">
                <div className={`text-3xl font-bold ${getRiskColor(result.riskScore)}`}>
                  {result.riskScore}
                </div>
                <div className="text-slate-400 text-sm">Risk Score</div>
              </div>
            </div>

            {/* Risk Meter */}
            <div className="relative h-3 bg-slate-700 rounded-full overflow-hidden">
              <div
                className={`absolute left-0 top-0 h-full rounded-full transition-all duration-1000 ${
                  result.riskScore >= 70
                    ? 'bg-gradient-to-r from-red-500 to-red-400'
                    : result.riskScore >= 50
                    ? 'bg-gradient-to-r from-orange-500 to-orange-400'
                    : result.riskScore >= 25
                    ? 'bg-gradient-to-r from-yellow-500 to-yellow-400'
                    : 'bg-gradient-to-r from-green-500 to-green-400'
                }`}
                style={{ width: `${result.riskScore}%` }}
              />
            </div>
          </div>

          {/* Email Authentication */}
          <div className="bg-slate-800/50 rounded-xl border border-slate-700 p-6">
            <h4 className="text-white font-semibold mb-4 flex items-center gap-2">
              <Shield className="w-5 h-5 text-slate-400" />
              Email Authentication Results
            </h4>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-4">
              <div className="bg-slate-700/30 rounded-lg p-4">
                <div className="text-slate-400 text-sm mb-2">SPF</div>
                <span className={`px-3 py-1 rounded-full text-sm font-medium border ${getAuthResultBadge(result.headerAnalysis.spfResult)}`}>
                  {result.headerAnalysis.spfResult.toUpperCase()}
                </span>
              </div>
              <div className="bg-slate-700/30 rounded-lg p-4">
                <div className="text-slate-400 text-sm mb-2">DKIM</div>
                <span className={`px-3 py-1 rounded-full text-sm font-medium border ${getAuthResultBadge(result.headerAnalysis.dkimResult)}`}>
                  {result.headerAnalysis.dkimResult.toUpperCase()}
                </span>
              </div>
              <div className="bg-slate-700/30 rounded-lg p-4">
                <div className="text-slate-400 text-sm mb-2">DMARC</div>
                <span className={`px-3 py-1 rounded-full text-sm font-medium border ${getAuthResultBadge(result.headerAnalysis.dmarcResult)}`}>
                  {result.headerAnalysis.dmarcResult.toUpperCase()}
                </span>
              </div>
            </div>

            {result.headerAnalysis.isSpoofed && (
              <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-4">
                <div className="flex items-center gap-2 text-red-400 font-medium mb-2">
                  <AlertTriangle className="w-5 h-5" />
                  Spoofing Indicators Detected
                </div>
                <ul className="list-disc list-inside text-slate-300 text-sm space-y-1">
                  {result.headerAnalysis.spoofingIndicators.map((indicator, index) => (
                    <li key={index}>{indicator}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          {/* Content Analysis */}
          <div className="bg-slate-800/50 rounded-xl border border-slate-700 p-6">
            <h4 className="text-white font-semibold mb-4 flex items-center gap-2">
              <FileText className="w-5 h-5 text-slate-400" />
              Content Analysis
            </h4>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div className="bg-slate-700/30 rounded-lg p-4 text-center">
                <div className={`text-2xl font-bold ${result.contentAnalysis.hasUrgentLanguage ? 'text-yellow-400' : 'text-white'}`}>
                  {result.contentAnalysis.urgentPhrases.length}
                </div>
                <div className="text-slate-400 text-sm">Urgent Phrases</div>
              </div>
              <div className="bg-slate-700/30 rounded-lg p-4 text-center">
                <div className="flex items-center justify-center gap-2">
                  <Link className="w-5 h-5 text-slate-400" />
                  <span className={`text-2xl font-bold ${result.contentAnalysis.suspiciousLinks.length > 0 ? 'text-red-400' : 'text-white'}`}>
                    {result.contentAnalysis.linkCount}
                  </span>
                </div>
                <div className="text-slate-400 text-sm">Links Found</div>
              </div>
              <div className="bg-slate-700/30 rounded-lg p-4 text-center">
                <div className="flex items-center justify-center gap-2">
                  <Paperclip className="w-5 h-5 text-slate-400" />
                  <span className={`text-2xl font-bold ${result.contentAnalysis.hasAttachments ? 'text-yellow-400' : 'text-white'}`}>
                    {result.contentAnalysis.attachmentTypes.length}
                  </span>
                </div>
                <div className="text-slate-400 text-sm">Attachments</div>
              </div>
              <div className="bg-slate-700/30 rounded-lg p-4 text-center">
                <div className={`text-2xl font-bold ${
                  result.contentAnalysis.grammarScore >= 70 ? 'text-green-400' :
                  result.contentAnalysis.grammarScore >= 50 ? 'text-yellow-400' : 'text-red-400'
                }`}>
                  {result.contentAnalysis.grammarScore}%
                </div>
                <div className="text-slate-400 text-sm">Grammar Score</div>
              </div>
            </div>

            {result.contentAnalysis.suspiciousLinks.length > 0 && (
              <div className="mt-4 bg-red-500/10 border border-red-500/30 rounded-lg p-4">
                <div className="text-red-400 font-medium mb-2">Suspicious Links Detected:</div>
                <ul className="list-disc list-inside text-slate-300 text-sm space-y-1">
                  {result.contentAnalysis.suspiciousLinks.map((link, index) => (
                    <li key={index} className="truncate">{link}</li>
                  ))}
                </ul>
              </div>
            )}

            {result.contentAnalysis.hasUrgentLanguage && (
              <div className="mt-4 bg-yellow-500/10 border border-yellow-500/30 rounded-lg p-4">
                <div className="text-yellow-400 font-medium mb-2">Urgent Language Detected:</div>
                <div className="flex flex-wrap gap-2">
                  {result.contentAnalysis.urgentPhrases.map((phrase, index) => (
                    <span key={index} className="px-2 py-1 bg-yellow-500/20 text-yellow-300 rounded text-sm">
                      "{phrase}"
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Phishing Indicators */}
          {result.indicators.length > 0 && (
            <div className="bg-slate-800/50 rounded-xl border border-slate-700 p-6">
              <h4 className="text-white font-semibold mb-4 flex items-center gap-2">
                <Shield className="w-5 h-5 text-slate-400" />
                Phishing Indicators ({result.indicators.length})
              </h4>
              <div className="space-y-3">
                {result.indicators.map((indicator, index) => (
                  <div
                    key={index}
                    className={`flex items-start gap-3 p-4 rounded-lg ${
                      indicator.type === 'critical'
                        ? 'bg-red-500/10 border border-red-500/30'
                        : indicator.type === 'warning'
                        ? 'bg-yellow-500/10 border border-yellow-500/30'
                        : 'bg-blue-500/10 border border-blue-500/30'
                    }`}
                  >
                    {getIndicatorIcon(indicator.type)}
                    <div className="flex-1">
                      <div className="flex items-center gap-2">
                        <span className="text-white font-medium">{indicator.category}</span>
                        <span className={`text-xs px-2 py-0.5 rounded ${
                          indicator.type === 'critical'
                            ? 'bg-red-500/30 text-red-300'
                            : indicator.type === 'warning'
                            ? 'bg-yellow-500/30 text-yellow-300'
                            : 'bg-blue-500/30 text-blue-300'
                        }`}>
                          {indicator.type.toUpperCase()}
                        </span>
                      </div>
                      <p className="text-slate-400 text-sm mt-1">{indicator.description}</p>
                    </div>
                    <div className="text-slate-500 text-sm">+{indicator.weight}</div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* AI Explanation */}
          <div className="bg-slate-800/50 rounded-xl border border-slate-700 overflow-hidden">
            <button
              onClick={() => setShowAIExplanation(!showAIExplanation)}
              className="w-full p-6 flex items-center justify-between hover:bg-slate-700/30 transition-colors"
            >
              <div className="flex items-center gap-3">
                <div className="p-2 bg-purple-500/20 rounded-lg">
                  <Bot className="w-5 h-5 text-purple-400" />
                </div>
                <div className="text-left">
                  <h4 className="text-white font-semibold">AI-Powered Analysis</h4>
                  <p className="text-slate-400 text-sm">Detailed explanation and recommendations</p>
                </div>
              </div>
              <div className={`transform transition-transform ${showAIExplanation ? 'rotate-180' : ''}`}>
                <svg className="w-5 h-5 text-slate-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 9l-7 7-7-7" />
                </svg>
              </div>
            </button>
            {showAIExplanation && result.aiExplanation && (
              <div className="px-6 pb-6 border-t border-slate-700 pt-4">
                <div className="prose prose-invert max-w-none">
                  <div className="text-slate-300 whitespace-pre-wrap text-sm leading-relaxed">
                    {result.aiExplanation.split('\n').map((line, index) => {
                      if (line.startsWith('**') && line.endsWith('**')) {
                        return <p key={index} className="font-bold text-white mt-4 mb-2">{line.replace(/\*\*/g, '')}</p>;
                      }
                      if (line.startsWith('•')) {
                        return <p key={index} className="ml-4">{line}</p>;
                      }
                      if (line.match(/^\d\./)) {
                        return <p key={index} className="ml-4">{line}</p>;
                      }
                      return <p key={index}>{line}</p>;
                    })}
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Timestamp */}
          <div className="flex items-center justify-center gap-2 text-slate-500 text-sm">
            <Clock className="w-4 h-4" />
            <span>Analyzed at {result.analyzedAt.toLocaleString()}</span>
          </div>
        </div>
      )}
    </div>
  );
};
