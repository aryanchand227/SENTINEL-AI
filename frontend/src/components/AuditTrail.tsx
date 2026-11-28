import React, { useState, useMemo } from 'react'
import { History, Download, Search } from 'lucide-react'
import type { AuditRecord } from '../types'

interface AuditTrailProps {
  auditRecords: AuditRecord[]
}

export const AuditTrail: React.FC<AuditTrailProps> = ({ auditRecords }) => {
  const [searchTerm, setSearchTerm] = useState('')
  const [statusFilter, setStatusFilter] = useState<'all' | 'ok' | 'failed'>('all')

  const isSuccessStatus = (st: string) => {
    const norm = st.toLowerCase()
    return norm === 'success' || norm === 'valid' || norm === 'completed'
  }

  const filteredRecords = useMemo(() => {
    return auditRecords.filter((rec) => {
      if (statusFilter === 'ok' && !isSuccessStatus(rec.status)) return false
      if (statusFilter === 'failed' && isSuccessStatus(rec.status)) return false
      if (searchTerm.trim()) {
        const needle = searchTerm.toLowerCase()
        const hay = `${rec.id} ${rec.action} ${rec.resource} ${rec.status} ${rec.details || ''}`.toLowerCase()
        if (!hay.includes(needle)) return false
      }
      return true
    })
  }, [auditRecords, searchTerm, statusFilter])

  const handleExportAudit = () => {
    const blob = new Blob([JSON.stringify(filteredRecords, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `sentinel-audit-trail-${new Date().toISOString().slice(0, 10)}.json`
    document.body.appendChild(a)
    a.click()
    a.remove()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  return (
    <div className="p-6 space-y-6 overflow-y-auto max-w-7xl mx-auto w-full">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900 border border-slate-800 p-5 rounded-xl">
        <div>
          <div className="flex items-center gap-2 text-sky-400 font-semibold text-xs tracking-wider uppercase mb-1">
            <History className="w-4 h-4" />
            <span>Compliance & Audit Trail</span>
          </div>
          <h1 className="text-xl font-bold text-slate-100">Analyst Investigation Audit Log</h1>
          <p className="text-xs text-slate-400 mt-1">
            Chronological audit ledger recording SQS query executions, validation status, duration, and analyst actions in this session.
          </p>
        </div>

        <button
          onClick={handleExportAudit}
          disabled={filteredRecords.length === 0}
          className="flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-sky-400 border border-slate-700 px-3 py-2 rounded-lg text-xs font-semibold transition disabled:opacity-40 self-start md:self-center"
        >
          <Download className="w-3.5 h-3.5" />
          <span>Export Audit JSON</span>
        </button>
      </div>

      {/* Audit Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <h2 className="text-sm font-bold text-slate-100">
            Recorded Execution Events ({filteredRecords.length} of {auditRecords.length})
          </h2>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2" />
              <input
                id="audit-search-input"
                name="auditSearch"
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Filter audit log..."
                className="bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-sky-500"
              />
            </div>

            {(['all', 'ok', 'failed'] as const).map((st) => (
              <button
                key={st}
                onClick={() => setStatusFilter(st)}
                className={`px-2.5 py-1 rounded text-[11px] font-semibold uppercase transition ${
                  statusFilter === st
                    ? 'bg-sky-500 text-white'
                    : 'bg-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {st}
              </button>
            ))}

            <span className="text-xs font-mono text-emerald-400 ml-2">Audit Compliance</span>
          </div>
        </div>

        {filteredRecords.length === 0 ? (
          <div className="text-center py-16 text-slate-400 text-xs">
            No audit records match the current filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 font-mono text-[11px] uppercase">
                  <th className="pb-2.5">Audit ID</th>
                  <th className="pb-2.5">Timestamp (UTC)</th>
                  <th className="pb-2.5">Action</th>
                  <th className="pb-2.5">Resource</th>
                  <th className="pb-2.5">Outcome</th>
                  <th className="pb-2.5">Duration</th>
                  <th className="pb-2.5">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-300 font-sans">
                {filteredRecords.map((rec) => (
                  <tr key={rec.id} className="hover:bg-slate-800/40 transition">
                    <td className="py-2.5 font-mono text-sky-400 font-semibold">{rec.id}</td>
                    <td className="py-2.5 font-mono text-slate-400 text-[11px]">
                      {new Date(rec.timestamp).toISOString()}
                    </td>
                    <td className="py-2.5 font-medium text-slate-200">{rec.action}</td>
                    <td className="py-2.5 font-mono text-slate-300">{rec.resource}</td>
                    <td className="py-2.5">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                          isSuccessStatus(rec.status)
                            ? 'bg-emerald-950 text-emerald-400 border border-emerald-800'
                            : 'bg-red-950 text-red-400 border border-red-800'
                        }`}
                      >
                        {rec.status}
                      </span>
                    </td>
                    <td className="py-2.5 font-mono text-slate-400 text-[11px]">
                      {rec.duration_ms !== undefined ? `${rec.duration_ms}ms` : '-'}
                    </td>
                    <td className="py-2.5 text-slate-400 text-[11px] max-w-xs truncate">
                      {rec.details || '-'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
