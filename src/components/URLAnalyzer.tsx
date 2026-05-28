import React, { useState } from 'react';
import {
  Link,
  Search,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Info,
  Globe,
  Shield,
  ExternalLink,
  Clock,
  Server,
  Lock,
  Unlock,
  Loader2,
  Bot,
} from 'lucide-react';
import { URLAnalysisResult } from '../types';
import { analyzeURL } from '../utils/phishingAnalysis';
import { sanitizeURL, validateURL, checkRateLimit, logSecurityEvent } from '../utils/security';
import { useAuth } from '../context/AuthContext';
import { useScanHistory } from '../context/ScanHistoryContext';

export const URLAnalyzer: React.FC = () => {
  const { user } = useAuth();
  const { addScan } = useScanHistory();
  const [url, setUrl] = useState('');
  const [result, setResult] = useState<URLAnalysisResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [showAIExplanation, setShowAIExplanation] = useState(false);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setResult(null);

    // Rate limiting
    const rateLimitKey = `url_analysis_${user?.id}`;
    const rateLimit = checkRateLimit(rateLimitKey, {
      maxRequests: 20,
      windowMs: 60000,
      blockDurationMs: 300000,
    });

    if (!rateLimit.allowed) {
      setError(`Rate limit exceeded. Please wait ${Math.ceil(rateLimit.resetTime / 1000)} seconds.`);
      logSecurityEvent('rate_limit_exceeded', 'URL analysis rate limit', false, user?.id, 'medium');
      return;
    }

    // Sanitize and validate URL
    const sanitizedURL = sanitizeURL(url.trim());
    if (!sanitizedURL) {
      setError('Invalid URL provided');
      return;
    }

    // Add protocol if missing
    let fullURL = sanitizedURL;
    if (!fullURL.match(/^https?:\/\//)) {
      fullURL = 'https://' + fullURL;
    }

    if (!validateURL(fullURL)) {
      setError('Please enter a valid URL (e.g., https://example.com)');
      return;
    }

    setLoading(true);
    logSecurityEvent('url_analysis', `Analyzing URL: ${fullURL}`, true, user?.id);

    try {
      const analysisResult = await analyzeURL(fullURL);
      setResult(analysisResult);
      setShowAIExplanation(false);

      addScan({
        type: 'url',
        target: fullURL,
        riskScore: analysisResult.riskScore,
        isPhishing: analysisResult.isPhishing,
        analyzedAt: analysisResult.analyzedAt,
        analyzedBy: user?.email || 'unknown',
        analyzerName: user?.name || 'Unknown User',
      });
    } catch (err) {
      setError('An error occurred while analyzing the URL. Please try again.');
      logSecurityEvent('url_analysis', `URL analysis failed: ${fullURL}`, false, user?.id, 'low');
    } finally {
      setLoading(false);
    }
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

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center gap-3">
        <div className="p-3 bg-blue-500/20 rounded-xl">
          <Link className="w-6 h-6 text-blue-400" />
        </div>
        <div>
          <h2 className="text-xl font-bold text-white">URL Analyzer</h2>
          <p className="text-slate-400 text-sm">Check URLs for phishing indicators and domain reputation</p>
        </div>
      </div>

      {/* Input Form */}
      <form onSubmit={handleAnalyze} className="space-y-4">
        <div className="relative">
          <Globe className="absolute left-4 top-1/2 transform -translate-y-1/2 text-slate-400 w-5 h-5" />
          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="Enter URL to analyze (e.g., https://suspicious-site.com)"
            className="w-full pl-12 pr-4 py-4 bg-slate-800/50 border border-slate-700 rounded-xl text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent transition-all"
          />
        </div>

        {error && (
          <div className="flex items-center gap-2 text-red-400 bg-red-400/10 px-4 py-3 rounded-lg">
            <AlertTriangle className="w-5 h-5 flex-shrink-0" />
            <span className="text-sm">{error}</span>
          </div>
        )}

        <button
          type="submit"
          disabled={loading || !url.trim()}
          className="w-full py-4 px-6 bg-gradient-to-r from-blue-500 to-purple-600 text-white font-semibold rounded-xl hover:from-blue-600 hover:to-purple-700 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:ring-offset-2 focus:ring-offset-slate-900 disabled:opacity-50 disabled:cursor-not-allowed transition-all flex items-center justify-center gap-2"
        >
          {loading ? (
            <>
              <Loader2 className="w-5 h-5 animate-spin" />
              Analyzing...
            </>
          ) : (
            <>
              <Search className="w-5 h-5" />
              Analyze URL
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
                    {result.isPhishing ? 'Potential Phishing Detected' : 'URL Appears Safe'}
                  </h3>
                  <p className="text-slate-400 text-sm truncate max-w-md">{result.url}</p>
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

          {/* Domain Information */}
          <div className="bg-slate-800/50 rounded-xl border border-slate-700 p-6">
            <h4 className="text-white font-semibold mb-4 flex items-center gap-2">
              <Server className="w-5 h-5 text-slate-400" />
              Domain Information
            </h4>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              <div className="bg-slate-700/30 rounded-lg p-4">
                <div className="text-slate-400 text-sm mb-1">Domain</div>
                <div className="text-white font-medium truncate">{result.domainInfo.domain}</div>
              </div>
              <div className="bg-slate-700/30 rounded-lg p-4">
                <div className="text-slate-400 text-sm mb-1">Reputation</div>
                <div className={`font-medium capitalize ${
                  result.domainInfo.reputation === 'good' ? 'text-green-400' :
                  result.domainInfo.reputation === 'malicious' ? 'text-red-400' :
                  result.domainInfo.reputation === 'suspicious' ? 'text-orange-400' :
                  'text-slate-300'
                }`}>
                  {result.domainInfo.reputation}
                </div>
              </div>
              <div className="bg-slate-700/30 rounded-lg p-4">
                <div className="text-slate-400 text-sm mb-1">SSL Certificate</div>
                <div className="flex items-center gap-2">
                  {result.domainInfo.hasSSL ? (
                    result.domainInfo.sslValid ? (
                      <>
                        <Lock className="w-4 h-4 text-green-400" />
                        <span className="text-green-400">Valid</span>
                      </>
                    ) : (
                      <>
                        <Unlock className="w-4 h-4 text-yellow-400" />
                        <span className="text-yellow-400">Invalid</span>
                      </>
                    )
                  ) : (
                    <>
                      <Unlock className="w-4 h-4 text-red-400" />
                      <span className="text-red-400">No SSL</span>
                    </>
                  )}
                </div>
              </div>
              <div className="bg-slate-700/30 rounded-lg p-4">
                <div className="text-slate-400 text-sm mb-1">Domain Age</div>
                <div className={`font-medium ${result.domainInfo.isNewDomain ? 'text-yellow-400' : 'text-green-400'}`}>
                  {result.domainInfo.isNewDomain ? 'Newly Registered' : 'Established'}
                </div>
              </div>
              <div className="bg-slate-700/30 rounded-lg p-4">
                <div className="text-slate-400 text-sm mb-1">IP Address</div>
                <div className="text-white font-mono text-sm">{result.domainInfo.ipAddress || 'N/A'}</div>
              </div>
              <div className="bg-slate-700/30 rounded-lg p-4">
                <div className="text-slate-400 text-sm mb-1">TLD Status</div>
                <div className={`font-medium ${result.domainInfo.isSuspiciousTLD ? 'text-orange-400' : 'text-green-400'}`}>
                  {result.domainInfo.isSuspiciousTLD ? 'Suspicious TLD' : 'Common TLD'}
                </div>
              </div>
            </div>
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

          {/* Sandbox Results */}
          {result.sandboxResult && (
            <div className="bg-slate-800/50 rounded-xl border border-slate-700 p-6">
              <h4 className="text-white font-semibold mb-4 flex items-center gap-2">
                <ExternalLink className="w-5 h-5 text-slate-400" />
                Sandbox Analysis
              </h4>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="bg-slate-700/30 rounded-lg p-4 text-center">
                  <div className="text-2xl font-bold text-white">{result.sandboxResult.formsDetected}</div>
                  <div className="text-slate-400 text-sm">Forms Detected</div>
                </div>
                <div className="bg-slate-700/30 rounded-lg p-4 text-center">
                  <div className={`text-2xl font-bold ${result.sandboxResult.passwordFieldsDetected > 0 ? 'text-yellow-400' : 'text-white'}`}>
                    {result.sandboxResult.passwordFieldsDetected}
                  </div>
                  <div className="text-slate-400 text-sm">Password Fields</div>
                </div>
                <div className="bg-slate-700/30 rounded-lg p-4 text-center">
                  <div className="text-2xl font-bold text-white">{result.sandboxResult.externalScripts}</div>
                  <div className="text-slate-400 text-sm">External Scripts</div>
                </div>
                <div className="bg-slate-700/30 rounded-lg p-4 text-center">
                  <div className={`text-2xl font-bold ${result.sandboxResult.iframesDetected > 0 ? 'text-yellow-400' : 'text-white'}`}>
                    {result.sandboxResult.iframesDetected}
                  </div>
                  <div className="text-slate-400 text-sm">iFrames</div>
                </div>
              </div>
              {result.sandboxResult.suspiciousElements.length > 0 && (
                <div className="mt-4 p-4 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
                  <div className="text-yellow-400 font-medium mb-2">Suspicious Elements Detected:</div>
                  <ul className="list-disc list-inside text-slate-300 text-sm space-y-1">
                    {result.sandboxResult.suspiciousElements.map((element, index) => (
                      <li key={index}>{element}</li>
                    ))}
                  </ul>
                </div>
              )}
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
