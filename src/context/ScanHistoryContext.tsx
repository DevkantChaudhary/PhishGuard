import React, { createContext, useContext, useState, useCallback } from 'react';

export interface ScanRecord {
  id: string;
  type: 'url' | 'email';
  target: string;
  riskScore: number;
  isPhishing: boolean;
  analyzedAt: Date;
  analyzedBy: string;
  analyzerName: string;
}

interface ScanHistoryContextType {
  scans: ScanRecord[];
  addScan: (scan: Omit<ScanRecord, 'id'>) => void;
  urlCount: number;
  emailCount: number;
  phishingCount: number;
  totalCount: number;
}

const ScanHistoryContext = createContext<ScanHistoryContextType | undefined>(undefined);

export const ScanHistoryProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [scans, setScans] = useState<ScanRecord[]>([]);

  const addScan = useCallback((scan: Omit<ScanRecord, 'id'>) => {
    const record: ScanRecord = {
      ...scan,
      id: crypto.randomUUID(),
    };
    setScans((prev) => [record, ...prev]);
  }, []);

  const urlCount = scans.filter((s) => s.type === 'url').length;
  const emailCount = scans.filter((s) => s.type === 'email').length;
  const phishingCount = scans.filter((s) => s.isPhishing).length;
  const totalCount = scans.length;

  return (
    <ScanHistoryContext.Provider value={{ scans, addScan, urlCount, emailCount, phishingCount, totalCount }}>
      {children}
    </ScanHistoryContext.Provider>
  );
};

export const useScanHistory = (): ScanHistoryContextType => {
  const context = useContext(ScanHistoryContext);
  if (context === undefined) {
    throw new Error('useScanHistory must be used within a ScanHistoryProvider');
  }
  return context;
};
