import React from 'react'
import {
  Crosshair,
  GitBranch,
  Flame,
  AlertTriangle,
  BarChart3,
} from 'lucide-react'
import type { CanonicalSecurityEvent, Finding } from '../types'

interface ThreatAnalysisProps {
  activeFindings: Finding[]
  events?: CanonicalSecurityEvent[]
}

export const ThreatAnalysis: React.FC<ThreatAnalysisProps> = ({ activeFindings, events = [] }) => {
  const mitreTechniques = [
    {
      id: 'T1110.001',
      name: 'Brute Force: Password Guessing',
      tactic: 'Credential Access',
      severity: 'High',
      description: 'Adversaries may use brute force techniques to attempt credential guessing or password spraying.',
      rule: 'CORR_001_AUTH_BRUTE_FORCE_SUCCESS / CORR_002',
    },
    {
      id: 'T1059.001',
      name: 'Command and Scripting Interpreter: PowerShell',
      tactic: 'Execution',
      severity: 'Critical',
      description: 'Adversaries may abuse PowerShell commands and scripts for execution and defense evasion.',
      rule: 'CORR_004_AUTH_TO_PROCESS_EXEC',
    },
    {
      id: 'T1078',
      name: 'Valid Accounts',
      tactic: 'Initial Access / Persistence',
      severity: 'High',
      description: 'Adversaries may obtain and abuse credentials of existing accounts across multiple origins.',
      rule: 'CORR_003_ACCOUNT_MULTI_ORIGIN',
    },
    {
      id: 'T1021.004',
      name: 'Remote Services: SSH',
      tactic: 'Lateral Movement',
      severity: 'High',
      description: 'Adversaries may use valid SSH credentials to move laterally across Linux or network hosts.',
      rule: 'CORR_001 / CORR_004',
    },
    {
      id: 'T1046',
      name: 'Network Service Discovery',
      tactic: 'Discovery',
      severity: 'Medium',
      description: 'Adversaries may scan ports and services across hosts to identify exposed attack surfaces.',
      rule: 'Telemetry Category: network',
    },
  ]

  const correlationRules = [
    {
      id: 'CORR_001_AUTH_BRUTE_FORCE_SUCCESS',
      name: 'Brute Force Sequence Followed by Success',
      condition: 'Multiple authentication failures followed by outcome=success within scope',
      deduction: '+25 Risk Points',
      status: 'ACTIVE',
    },
    {
      id: 'CORR_002_MULTI_ACCOUNT_TARGETING',
      name: 'Single Source Targeting Multiple Accounts',
      condition: 'Single source IP targeting 3+ distinct usernames (credential spray)',
      deduction: '+20 Risk Points',
      status: 'ACTIVE',
    },
    {
      id: 'CORR_003_ACCOUNT_MULTI_ORIGIN',
      name: 'Account Authenticated from Multiple Origins',
      condition: 'Single account logging in successfully from 2+ distinct IP addresses',
      deduction: '+15 Risk Points',
      status: 'ACTIVE',
    },
    {
      id: 'CORR_004_AUTH_TO_PROCESS_EXEC',
      name: 'Process Execution Following Authentication',
      condition: 'Process creation observed on same host after successful logon',
      deduction: '+10 Risk Points',
      status: 'ACTIVE',
    },
  ]

  // Live telemetry breakdown chart data
  const categoryCounts = events.reduce((acc, ev) => {
    const cat = ev.event.category || 'unknown'
    acc[cat] = (acc[cat] || 0) + 1
    return acc
  }, {} as Record<string, number>)
  const categoryEntries = Object.entries(categoryCounts).sort((a, b) => b[1] - a[1])
  const maxCategoryCount = categoryEntries.length > 0 ? categoryEntries[0][1] : 1

  return (
    <div className="p-6 space-y-6 overflow-y-auto max-w-7xl mx-auto w-full">
      {/* Header */}
      <div className="bg-slate-900 border border-slate-800 p-5 rounded-xl">
        <div className="flex items-center gap-2 text-sky-400 font-semibold text-xs tracking-wider uppercase mb-1">
          <Crosshair className="w-4 h-4" />
          <span>ATT&CK Threat Matrix & Correlation Engine</span>
        </div>
        <h1 className="text-xl font-bold text-slate-100">Deterministic Threat & Correlation Analysis</h1>
        <p className="text-xs text-slate-400 mt-1">
          Cataloged MITRE ATT&CK techniques, deterministic correlation engine rules (CORR_001 to CORR_004), and transparent risk scoring drivers.
        </p>
      </div>

      {/* Live Telemetry Distribution Visualization */}
      {categoryEntries.length > 0 && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <BarChart3 className="w-4 h-4 text-sky-400" />
              <h2 className="text-sm font-bold text-slate-100">
                Telemetry Category Distribution ({events.length} Events Loaded)
              </h2>
            </div>
            <span className="text-xs font-mono text-slate-400">Live Event Breakdown</span>
          </div>

          <div className="space-y-2.5">
            {categoryEntries.map(([cat, cnt]) => {
              const pct = Math.round((cnt / events.length) * 100)
              const widthPct = Math.max(4, Math.round((cnt / maxCategoryCount) * 100))
              return (
                <div key={cat} className="space-y-1">
                  <div className="flex justify-between text-xs">
                    <span className="font-mono capitalize text-slate-200">{cat}</span>
                    <span className="font-mono text-slate-400">
                      {cnt} {cnt === 1 ? 'event' : 'events'} ({pct}%)
                    </span>
                  </div>
                  <div className="w-full h-2.5 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
                    <div
                      style={{ width: `${widthPct}%` }}
                      className="h-full bg-gradient-to-r from-sky-500 to-cyan-400 rounded-full transition-all"
                    />
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* Active Correlated Findings in Scope */}
      {activeFindings.length > 0 && (
        <div className="bg-slate-900 border border-red-900/40 rounded-xl p-5 space-y-3">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-red-400" />
            <h2 className="text-sm font-bold text-slate-100">
              Active Correlated Findings in Current Scope ({activeFindings.length})
            </h2>
          </div>
          <div className="space-y-2">
            {activeFindings.map((f, i) => (
              <div key={i} className="bg-slate-950 p-3 rounded-lg border border-slate-800 text-xs flex justify-between items-center">
                <div>
                  <span className="font-bold text-slate-100">{f.title}</span>
                  <span className="text-slate-400 ml-2 font-mono text-[11px]">({f.classification})</span>
                </div>
                <span className="font-mono text-red-400 uppercase text-[10px] px-2 py-0.5 rounded bg-red-950 border border-red-800">
                  {f.severity}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* MITRE ATT&CK Techniques Grid */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-bold text-slate-100">
            MITRE ATT&CK Enterprise Techniques Catalog (v14.1)
          </h2>
          <span className="text-xs font-mono text-slate-400">Snapshot Verified</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {mitreTechniques.map((tech) => (
            <div
              key={tech.id}
              className="bg-slate-950 p-4 rounded-lg border border-slate-800 space-y-2 hover:border-slate-700 transition"
            >
              <div className="flex justify-between items-start">
                <span className="font-mono text-xs font-bold text-sky-400 bg-sky-950/60 px-2 py-0.5 rounded border border-sky-800/80">
                  {tech.id}
                </span>
                <span className="text-[10px] font-semibold uppercase px-2 py-0.5 rounded bg-red-950 text-red-300 border border-red-800">
                  {tech.severity}
                </span>
              </div>

              <h3 className="text-xs font-bold text-slate-100">{tech.name}</h3>
              <span className="text-[10px] text-slate-400 font-mono block">Tactic: {tech.tactic}</span>
              <p className="text-xs text-slate-300 leading-relaxed">{tech.description}</p>

              <div className="pt-2 border-t border-slate-800/80 text-[10px] text-slate-400 font-mono">
                Triggered By: <span className="text-sky-300">{tech.rule}</span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Correlation Engine Rules */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <GitBranch className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-bold text-slate-100">Deterministic Correlation Engine Rules</h2>
          </div>
          <span className="text-xs font-mono text-emerald-400">Section 10 Implementation</span>
        </div>

        <div className="space-y-3">
          {correlationRules.map((rule) => (
            <div
              key={rule.id}
              className="bg-slate-950 p-4 rounded-lg border border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs"
            >
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="font-mono font-bold text-sky-400">{rule.id}</span>
                  <span className="font-semibold text-slate-200">{rule.name}</span>
                </div>
                <p className="text-slate-400 text-[11px] font-mono">{rule.condition}</p>
              </div>

              <div className="flex items-center gap-3 shrink-0">
                <span className="font-mono text-orange-400 font-bold bg-orange-950/60 px-2 py-0.5 rounded border border-orange-800">
                  {rule.deduction}
                </span>
                <span className="font-mono text-[10px] text-emerald-400 bg-emerald-950/80 px-2 py-0.5 rounded border border-emerald-800">
                  {rule.status}
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Transparent Risk Score Breakdown */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
        <div className="flex items-center gap-2 text-sm font-bold text-slate-100">
          <Flame className="w-4 h-4 text-orange-400" />
          <span>Explainable Bounded Risk Calculation Model</span>
        </div>
        <p className="text-xs text-slate-300 leading-relaxed">
          Unlike black-box risk engines, SENTINEL AI calculates transparent, deterministic risk scores bounded strictly between 0 and 100 with explicit mathematical drivers:
        </p>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs pt-1">
          <div className="bg-slate-950 p-3 rounded border border-slate-800 space-y-1">
            <span className="text-[10px] font-bold text-slate-400 uppercase block">1. Base Threat Driver</span>
            <p className="text-slate-300 text-[11px]">
              Calculated from verified finding severity ratings: Critical (+35), High (+20), Medium (+10).
            </p>
          </div>
          <div className="bg-slate-950 p-3 rounded border border-slate-800 space-y-1">
            <span className="text-[10px] font-bold text-slate-400 uppercase block">2. Evidence Density</span>
            <p className="text-slate-300 text-[11px]">
              Weighted (+2 per verified event ID) to elevate multi-event distributed attack campaigns.
            </p>
          </div>
          <div className="bg-slate-950 p-3 rounded border border-slate-800 space-y-1">
            <span className="text-[10px] font-bold text-slate-400 uppercase block">3. Mitigating Bounds</span>
            <p className="text-slate-300 text-[11px]">
              Strictly clamped to [0, 100]. Mitigating factors (e.g. block actions) apply explicit deductions.
            </p>
          </div>
        </div>
      </div>
    </div>
  )
}
