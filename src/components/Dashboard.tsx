import React from 'react';
import {
  Shield,
  Link,
  Mail,
  AlertTriangle,
  CheckCircle,
  TrendingUp,
  Activity,
  BarChart3,
  Clock,
  Inbox,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useScanHistory, ScanRecord } from '../context/ScanHistoryContext';

const timeAgo = (date: Date): string => {
  const seconds = Math.floor((Date.now() - date.getTime()) / 1000);
  if (seconds < 5) return 'just now';
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return date.toLocaleDateString();
};

export const Dashboard: React.FC = () => {
  const { user } = useAuth();
  const { scans, urlCount, emailCount, phishingCount, totalCount } = useScanHistory();

  const safeCount = totalCount - phishingCount;
  const detectionRate = totalCount > 0 ? Math.round((phishingCount / totalCount) * 100) : 0;

  const stats = [
    {
      label: 'Total Analyses',
      value: totalCount,
      icon: Activity,
      bgColor: 'bg-blue-500/20',
      iconColor: 'text-blue-400',
    },
    {
      label: 'URLs Analyzed',
      value: urlCount,
      icon: Link,
      bgColor: 'bg-purple-500/20',
      iconColor: 'text-purple-400',
    },
    {
      label: 'Emails Analyzed',
      value: emailCount,
      icon: Mail,
      bgColor: 'bg-pink-500/20',
      iconColor: 'text-pink-400',
    },
    {
      label: 'Threats Detected',
      value: phishingCount,
      icon: AlertTriangle,
      bgColor: 'bg-red-500/20',
      iconColor: 'text-red-400',
    },
  ];

  // Only show last 10 scans
  const recentScans = scans.slice(0, 10);

  return (
    <div className="space-y-8">
      {/* Welcome Section */}
      <div className="bg-gradient-to-r from-blue-500/20 to-purple-500/20 rounded-2xl p-6 border border-blue-500/30">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-2xl font-bold text-white mb-2">
              Welcome back, {user?.name?.split(' ')[0]}! 👋
            </h1>
            <p className="text-slate-300">
              Monitor and analyze potential phishing threats in real-time
            </p>
          </div>
          <div className="hidden md:flex items-center gap-3 bg-slate-800/50 px-4 py-2 rounded-xl">
            <div className={`w-2 h-2 rounded-full ${totalCount > 0 ? 'bg-green-500 animate-pulse' : 'bg-slate-500'}`} />
            <span className="text-slate-300 text-sm">System Active</span>
          </div>
        </div>
      </div>

      {/* Stats Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {stats.map((stat) => (
          <div
            key={stat.label}
            className="bg-slate-800/50 rounded-xl p-6 border border-slate-700 hover:border-slate-600 transition-colors"
          >
            <div className="flex items-center justify-between mb-4">
              <div className={`p-3 rounded-xl ${stat.bgColor}`}>
                <stat.icon className={`w-6 h-6 ${stat.iconColor}`} />
              </div>
            </div>
            <div className="text-3xl font-bold text-white mb-1">{stat.value}</div>
            <div className="text-slate-400 text-sm">{stat.label}</div>
          </div>
        ))}
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Detection Overview */}
        <div className="bg-slate-800/50 rounded-xl p-6 border border-slate-700">
          <div className="flex items-center justify-between mb-6">
            <h3 className="text-lg font-semibold text-white flex items-center gap-2">
              <BarChart3 className="w-5 h-5 text-slate-400" />
              Detection Overview
            </h3>
          </div>
          
          <div className="space-y-6">
            <div className="flex items-center gap-4">
              <div className="w-32 h-32 relative">
                <svg className="w-32 h-32 transform -rotate-90" viewBox="0 0 100 100">
                  <circle
                    cx="50"
                    cy="50"
                    r="40"
                    fill="none"
                    stroke="#334155"
                    strokeWidth="12"
                  />
                  {totalCount > 0 && (
                    <>
                      <circle
                        cx="50"
                        cy="50"
                        r="40"
                        fill="none"
                        stroke="#22c55e"
                        strokeWidth="12"
                        strokeDasharray={`${(safeCount / totalCount) * 251.2} 251.2`}
                        strokeLinecap="round"
                      />
                      <circle
                        cx="50"
                        cy="50"
                        r="40"
                        fill="none"
                        stroke="#ef4444"
                        strokeWidth="12"
                        strokeDasharray={`${(phishingCount / totalCount) * 251.2} 251.2`}
                        strokeDashoffset={-((safeCount / totalCount) * 251.2)}
                        strokeLinecap="round"
                      />
                    </>
                  )}
                </svg>
                <div className="absolute inset-0 flex items-center justify-center">
                  <span className="text-2xl font-bold text-white">{detectionRate}%</span>
                </div>
              </div>
              <div className="flex-1 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <div className="w-3 h-3 rounded-full bg-green-500" />
                    <span className="text-slate-300">Safe</span>
                  </div>
                  <span className="text-white font-medium">{safeCount}</span>
                </div>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <div className="w-3 h-3 rounded-full bg-red-500" />
                    <span className="text-slate-300">Phishing</span>
                  </div>
                  <span className="text-white font-medium">{phishingCount}</span>
                </div>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <div className="w-3 h-3 rounded-full bg-slate-500" />
                    <span className="text-slate-300">Detection Rate</span>
                  </div>
                  <span className="text-white font-medium">{detectionRate}%</span>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Recent Activity - REAL SCANS */}
        <div className="bg-slate-800/50 rounded-xl p-6 border border-slate-700">
          <div className="flex items-center justify-between mb-6">
            <h3 className="text-lg font-semibold text-white flex items-center gap-2">
              <Clock className="w-5 h-5 text-slate-400" />
              Recent Activity
            </h3>
            {totalCount > 0 && (
              <span className="text-xs text-slate-500">{totalCount} total scan{totalCount !== 1 ? 's' : ''}</span>
            )}
          </div>
          
          {recentScans.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-10 text-center">
              <div className="p-4 bg-slate-700/30 rounded-full mb-4">
                <Inbox className="w-8 h-8 text-slate-500" />
              </div>
              <p className="text-slate-400 font-medium mb-1">No scans yet</p>
              <p className="text-slate-500 text-sm max-w-xs">
                Run a URL or Email analysis and the results will appear here in real-time.
              </p>
            </div>
          ) : (
            <div className="space-y-3 max-h-[340px] overflow-y-auto pr-1 custom-scrollbar">
              {recentScans.map((scan: ScanRecord) => (
                <div key={scan.id} className="flex items-center gap-3 p-3 bg-slate-700/30 rounded-lg hover:bg-slate-700/50 transition-colors">
                  <div className={`p-2 rounded-lg flex-shrink-0 ${scan.type === 'url' ? 'bg-blue-500/20' : 'bg-purple-500/20'}`}>
                    {scan.type === 'url' ? (
                      <Link className="w-4 h-4 text-blue-400" />
                    ) : (
                      <Mail className="w-4 h-4 text-purple-400" />
                    )}
                  </div>
                  <div className="flex-1 min-w-0">
                    <p className="text-white text-sm truncate">{scan.target}</p>
                    <div className="flex items-center gap-2 text-xs text-slate-500">
                      <span>{timeAgo(scan.analyzedAt)}</span>
                      <span>·</span>
                      <span className="truncate">by {scan.analyzerName}</span>
                      <span>·</span>
                      <span className={
                        scan.riskScore >= 70 ? 'text-red-400' :
                        scan.riskScore >= 50 ? 'text-orange-400' :
                        scan.riskScore >= 25 ? 'text-yellow-400' : 'text-green-400'
                      }>
                        Risk {scan.riskScore}
                      </span>
                    </div>
                  </div>
                  {scan.isPhishing ? (
                    <AlertTriangle className="w-5 h-5 text-red-400 flex-shrink-0" />
                  ) : (
                    <CheckCircle className="w-5 h-5 text-green-400 flex-shrink-0" />
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Security Status */}
      <div className="bg-slate-800/50 rounded-xl p-6 border border-slate-700">
        <div className="flex items-center justify-between mb-6">
          <h3 className="text-lg font-semibold text-white flex items-center gap-2">
            <Shield className="w-5 h-5 text-slate-400" />
            Security Status
          </h3>
        </div>
        
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="bg-green-500/10 border border-green-500/30 rounded-lg p-4">
            <div className="flex items-center gap-3 mb-2">
              <CheckCircle className="w-5 h-5 text-green-400" />
              <span className="text-green-400 font-medium">2FA Enabled</span>
            </div>
            <p className="text-slate-400 text-sm">Your account is protected with two-factor authentication</p>
          </div>
          <div className="bg-green-500/10 border border-green-500/30 rounded-lg p-4">
            <div className="flex items-center gap-3 mb-2">
              <CheckCircle className="w-5 h-5 text-green-400" />
              <span className="text-green-400 font-medium">Session Secure</span>
            </div>
            <p className="text-slate-400 text-sm">Your session is encrypted and protected</p>
          </div>
          <div className="bg-green-500/10 border border-green-500/30 rounded-lg p-4">
            <div className="flex items-center gap-3 mb-2">
              <CheckCircle className="w-5 h-5 text-green-400" />
              <span className="text-green-400 font-medium">Rate Limiting Active</span>
            </div>
            <p className="text-slate-400 text-sm">Protection against denial of service attacks</p>
          </div>
        </div>
      </div>

      {/* Quick Tips */}
      <div className="bg-gradient-to-r from-purple-500/10 to-pink-500/10 rounded-xl p-6 border border-purple-500/30">
        <h3 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
          <TrendingUp className="w-5 h-5 text-purple-400" />
          Security Tips
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          <div className="bg-slate-800/50 rounded-lg p-4">
            <p className="text-slate-300 text-sm">
              🔗 Always verify URLs before clicking, especially in emails claiming to be from banks or services
            </p>
          </div>
          <div className="bg-slate-800/50 rounded-lg p-4">
            <p className="text-slate-300 text-sm">
              📧 Check sender email addresses carefully - look for misspellings or unusual domains
            </p>
          </div>
          <div className="bg-slate-800/50 rounded-lg p-4">
            <p className="text-slate-300 text-sm">
              ⚠️ Be wary of urgent requests - legitimate companies rarely pressure you to act immediately
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
