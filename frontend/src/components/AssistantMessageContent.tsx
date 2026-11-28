import React, { useState } from 'react'
import {
  Sparkles,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Database,
  GitBranch,
  Crosshair,
  ChevronDown,
  ChevronUp,
  SearchX,
  Code2,
} from 'lucide-react'
import type {
  AttackCandidateItem,
  CorrelationItem,
  MessageItem,
} from '../types'

interface AssistantMessageContentProps {
  message: MessageItem
  onInspectEvidence?: (evidenceId: string) => void
  onSendMessage?: (query: string) => void
}

interface ParsedSections {
  isSynthetic: boolean
  provider: string | null
  eventCount: number | null
  analystAssessment: string | null
  riskLevel: string | null
  riskScore: number | null
  scoreDrivers: string[]
  mitigatingFactors: string[]
  correlations: CorrelationItem[]
  mitreRows: AttackCandidateItem[]
  warnings: string[]
  errors: string[]
  noEventsFound: boolean
  disclaimer: string | null
  extraBlocks: string[]
}

function renderInlineMarkdown(text: string): React.ReactNode[] {
  const tokens = text.split(/(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g)
  return tokens.map((tok, idx) => {
    if (tok.startsWith('**') && tok.endsWith('**') && tok.length > 4) {
      return (
        <strong key={idx} className="font-semibold text-slate-100">
          {tok.slice(2, -2)}
        </strong>
      )
    }
    if (tok.startsWith('`') && tok.endsWith('`') && tok.length > 2) {
      return (
        <code
          key={idx}
          className="px-1.5 py-0.5 rounded bg-slate-800/90 text-sky-300 font-mono text-[11px] border border-slate-700/60"
        >
          {tok.slice(1, -1)}
        </code>
      )
    }
    if (tok.startsWith('*') && tok.endsWith('*') && tok.length > 2) {
      return (
        <em key={idx} className="italic text-slate-300">
          {tok.slice(1, -1)}
        </em>
      )
    }
    return <React.Fragment key={idx}>{tok}</React.Fragment>
  })
}

function parseAssistantOutput(message: MessageItem): ParsedSections {
  const content = message.content || ''
  const meta = message.metadata

  const parsed: ParsedSections = {
    isSynthetic:
      meta?.data_mode === 'synthetic' ||
      content.includes('SYNTHETIC DATA DISCLOSURE'),
    provider: meta?.provider || (meta?.query_spec?.provider ?? null),
    eventCount: meta?.result_count ?? null,
    analystAssessment: null,
    riskLevel: meta?.risk_assessment?.severity?.toUpperCase() || null,
    riskScore: meta?.risk_assessment?.score ?? null,
    scoreDrivers: meta?.risk_assessment?.factors_increased || [],
    mitigatingFactors: meta?.risk_assessment?.factors_reduced || [],
    correlations: meta?.correlations || [],
    mitreRows: meta?.attack_candidates || [],
    warnings: [],
    errors: [],
    noEventsFound: false,
    disclaimer: null,
    extraBlocks: [],
  }

  // Extract provider & count from summary line if not in metadata
  const summaryMatch = content.match(
    /Retrieved\s+\*\*(\d+)\*\*\s+normalized security events via provider\s+`([^`]+)`/i
  )
  if (summaryMatch) {
    if (parsed.eventCount === null) parsed.eventCount = Number(summaryMatch[1])
    if (!parsed.provider) parsed.provider = summaryMatch[2]
  }
  if (content.includes('No Events Detected')) {
    parsed.noEventsFound = true
    if (parsed.eventCount === null) parsed.eventCount = 0
  }

  // Extract Groq Analyst Assessment cleanly
  const assessMatch = content.match(/\*\*Analyst Assessment:\*\*\s*([^\n]+(?:\n(?!\n|\*\*|###)[^\n]+)*)/)
  if (assessMatch) {
    parsed.analystAssessment = assessMatch[1].trim()
  }

  // Parse Risk level / score & drivers from markdown if not in metadata
  if (parsed.riskLevel === null) {
    const riskMatch = content.match(/\*\*Assessed Risk Level:\*\*\s*`([^`]+)`\s*\(Score:\s*(\d+)\/100\)/)
    if (riskMatch) {
      parsed.riskLevel = riskMatch[1]
      parsed.riskScore = Number(riskMatch[2])
    }
  }
  if (parsed.scoreDrivers.length === 0) {
    const driversBlock = content.match(/\*Score Drivers:\*\n((?:- [^\n]+\n?)+)/)
    if (driversBlock) {
      parsed.scoreDrivers = driversBlock[1]
        .trim()
        .split('\n')
        .map((l) => l.replace(/^- /, '').trim())
    }
  }
  if (parsed.mitigatingFactors.length === 0) {
    const mitBlock = content.match(/\*Mitigating Factors:\*\n((?:- [^\n]+\n?)+)/)
    if (mitBlock) {
      parsed.mitigatingFactors = mitBlock[1]
        .trim()
        .split('\n')
        .map((l) => l.replace(/^- /, '').trim())
    }
  }

  // Fallback MITRE table parser when metadata.attack_candidates wasn't recorded
  if (parsed.mitreRows.length === 0 && content.includes('### MITRE ATT&CK Mappings')) {
    const tableLines = content
      .split('### MITRE ATT&CK Mappings')[1]
      .split('\n')
      .filter((l) => l.trim().startsWith('|') && !l.includes('---') && !l.includes('Technique ID'))
    for (const row of tableLines) {
      const cells = row
        .split('|')
        .slice(1, -1)
        .map((c) => c.trim().replace(/^`|`$/g, ''))
      if (cells.length >= 4) {
        parsed.mitreRows.push({
          technique_id: cells[0],
          technique_name: cells[1],
          tactic: cells[2],
          confidence: cells[3],
          evidence_ids: cells[4] ? [cells[4]] : [],
        })
      }
    }
  }

  // Fallback correlation cards parser when metadata.correlations wasn't recorded
  if (parsed.correlations.length === 0 && content.includes('### Correlated Activity Patterns')) {
    const corrSection = content
      .split('### Correlated Activity Patterns')[1]
      .split('### MITRE ATT&CK Mappings')[0]
    const corrChunks = corrSection.split(/^#### /m).filter((c) => c.trim())
    corrChunks.forEach((chunk, idx) => {
      const lines = chunk.trim().split('\n')
      const headMatch = lines[0].match(/^([^\s]+)\s+\(`([^`]+)` confidence\)/)
      if (!headMatch) return
      const body = lines.slice(1).join('\n')
      const rationaleMatch = body.match(/\*Rationale:\*\s*([^\n]+)/)
      const entitiesMatch = body.match(/\*Entities Involved:\*\s*([^\n]+)/)
      const evMatch = body.match(/\*Supporting Evidence:\*\s*`([^`]+)`/)
      const altMatch = body.match(/\*Alternative Explanations:\*\n((?:- [^\n]+\n?)+)/)
      parsed.correlations.push({
        correlation_id: `parsed-${idx}`,
        rule_id: headMatch[1],
        confidence_label: headMatch[2].toLowerCase(),
        observed_relationship: lines[1]?.trim() || '',
        rationale: rationaleMatch ? rationaleMatch[1].trim() : '',
        entities_involved: entitiesMatch
          ? entitiesMatch[1].split(',').map((s) => s.trim()).filter(Boolean)
          : [],
        related_evidence_ids: evMatch
          ? evMatch[1].split(',').map((s) => s.trim()).filter(Boolean)
          : [],
        alternative_explanations: altMatch
          ? altMatch[1].trim().split('\n').map((l) => l.replace(/^- /, '').trim())
          : [],
      })
    })
  }

  // Extract warnings / errors
  const warnMatch = content.match(/\*\*(?:Operational )?Warnings:\*\*\n((?:- [^\n]+\n?)+)/)
  if (warnMatch) {
    parsed.warnings = warnMatch[1].trim().split('\n').map((l) => l.replace(/^- /, '').trim())
  }
  const errMatch = content.match(/\*\*(?:Operational )?Errors:\*\*\n((?:- [^\n]+\n?)+)/)
  if (errMatch) {
    parsed.errors = errMatch[1].trim().split('\n').map((l) => l.replace(/^- /, '').trim())
  }

  const discMatch = content.match(/\*(Investigation findings are derived strictly[^*]+)\*/)
  if (discMatch) parsed.disclaimer = discMatch[1].trim()

  // Catch any unmatched message types (e.g., Clarification Required / custom responses)
  const knownStructured =
    parsed.analystAssessment ||
    parsed.riskLevel ||
    parsed.correlations.length > 0 ||
    parsed.mitreRows.length > 0 ||
    parsed.noEventsFound
  if (!knownStructured && content.trim()) {
    parsed.extraBlocks = content.split('\n\n').map((b) => b.trim()).filter(Boolean)
  }

  return parsed
}

function getRiskStyle(severity: string | null): { badge: string; bar: string; border: string } {
  switch ((severity || '').toLowerCase()) {
    case 'critical':
      return {
        badge: 'bg-red-950/90 text-red-300 border-red-700',
        bar: 'from-orange-500 to-red-600',
        border: 'border-red-900/50',
      }
    case 'high':
      return {
        badge: 'bg-orange-950/90 text-orange-300 border-orange-700',
        bar: 'from-amber-500 to-orange-600',
        border: 'border-orange-900/50',
      }
    case 'medium':
      return {
        badge: 'bg-amber-950/90 text-amber-300 border-amber-700',
        bar: 'from-yellow-500 to-amber-500',
        border: 'border-amber-900/50',
      }
    case 'low':
      return {
        badge: 'bg-sky-950/90 text-sky-300 border-sky-700',
        bar: 'from-emerald-500 to-sky-500',
        border: 'border-sky-900/50',
      }
    default:
      return {
        badge: 'bg-slate-800 text-slate-300 border-slate-700',
        bar: 'from-slate-500 to-sky-500',
        border: 'border-slate-800',
      }
  }
}

export const AssistantMessageContent: React.FC<AssistantMessageContentProps> = ({
  message,
  onInspectEvidence,
  onSendMessage,
}) => {
  const [showAllEvidence, setShowAllEvidence] = useState(false)
  const [showQueryPlan, setShowQueryPlan] = useState(false)

  const data = parseAssistantOutput(message)
  const evidenceIds = message.metadata?.evidence_ids || []
  const querySpec = message.metadata?.query_spec
  const riskStyle = getRiskStyle(data.riskLevel)

  const visibleEvidence = showAllEvidence ? evidenceIds : evidenceIds.slice(0, 6)
  const hiddenCount = Math.max(0, evidenceIds.length - 6)

  return (
    <div className="space-y-3.5 text-xs">
      {/* Synthetic disclosure strip if applicable */}
      {data.isSynthetic && (
        <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-red-950/50 border border-red-800/70 text-red-200 text-[11px]">
          <AlertTriangle className="w-3.5 h-3.5 text-red-400 shrink-0" />
          <span>
            <strong>Synthetic Mode:</strong> Simulated security telemetry evaluated.
          </span>
        </div>
      )}

      {/* Telemetry Metadata Strip */}
      <div className="flex flex-wrap items-center gap-2 text-[11px]">
        {data.provider && (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-950 border border-slate-800 text-slate-300 font-mono">
            <Database className="w-3 h-3 text-sky-400" />
            <span>{data.provider}</span>
          </span>
        )}
        <span
          className={`inline-flex items-center gap-1 px-2 py-1 rounded-md font-mono font-semibold border ${
            data.isSynthetic
              ? 'bg-red-950/70 text-red-300 border-red-800/80'
              : 'bg-emerald-950/70 text-emerald-300 border-emerald-800/80'
          }`}
        >
          {data.isSynthetic ? 'SYNTHETIC' : 'LIVE TELEMETRY'}
        </span>
        {data.eventCount !== null && (
          <span className="px-2.5 py-1 rounded-md bg-slate-950 border border-slate-800 text-slate-200 font-mono">
            <strong className="text-sky-400">{data.eventCount}</strong> Events Analyzed
          </span>
        )}
        {data.correlations.length > 0 && (
          <span className="px-2.5 py-1 rounded-md bg-amber-950/50 border border-amber-800/70 text-amber-300 font-semibold">
            {data.correlations.length} Pattern{data.correlations.length > 1 ? 's' : ''} Matched
          </span>
        )}
        {querySpec && (
          <button
            type="button"
            onClick={() => setShowQueryPlan((v) => !v)}
            className="ml-auto inline-flex items-center gap-1 px-2 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-sky-300 transition font-mono"
          >
            <Code2 className="w-3 h-3" />
            <span>SQS Plan</span>
            {showQueryPlan ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
          </button>
        )}
      </div>

      {/* Collapsible SQS Query Plan */}
      {showQueryPlan && querySpec && (
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1.5 text-[11px] font-mono">
          <div className="text-slate-400">
            Intent: <span className="text-slate-200 font-sans">{querySpec.intent}</span>
          </div>
          {querySpec.filters?.length > 0 ? (
            <div className="flex flex-wrap gap-1.5 pt-1">
              {querySpec.filters.map((f: any, idx: number) => (
                <span
                  key={idx}
                  className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-sky-300"
                >
                  {f.field} {f.operator} {JSON.stringify(f.value)}
                </span>
              ))}
            </div>
          ) : (
            <div className="text-slate-500">Filters: none (broad time-window scan)</div>
          )}
        </div>
      )}

      {/* Groq Executive Assessment Card */}
      {data.analystAssessment && (
        <div className="bg-gradient-to-br from-sky-950/60 via-slate-950/80 to-slate-950 border border-sky-700/50 p-3.5 rounded-xl space-y-1.5">
          <div className="flex items-center gap-1.5 text-sky-400 font-bold text-[11px] uppercase tracking-wider">
            <Sparkles className="w-3.5 h-3.5" />
            <span>AI Analyst Executive Assessment</span>
          </div>
          <p className="text-[13px] text-slate-100 leading-relaxed font-sans">
            {renderInlineMarkdown(data.analystAssessment)}
          </p>
        </div>
      )}

      {/* Empty Search Result Card */}
      {data.noEventsFound && (
        <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-2.5">
          <div className="flex items-center gap-2 text-slate-200 font-semibold">
            <SearchX className="w-4 h-4 text-amber-400" />
            <span>No Security Events Matched Current Filters</span>
          </div>
          <p className="text-slate-400 text-xs leading-relaxed">
            No telemetry matched the active filter criteria in the queried window.
          </p>
          {onSendMessage && (
            <button
              type="button"
              onClick={() => onSendMessage('Review all security events in the last 24 hours.')}
              className="text-[11px] bg-slate-800 hover:bg-slate-700 text-sky-300 border border-slate-700 px-3 py-1 rounded-md transition"
            >
              Broaden search to all categories (last 24h)
            </button>
          )}
        </div>
      )}

      {/* Risk Posture Card */}
      {data.riskLevel !== null && data.riskScore !== null && (
        <div className={`bg-slate-950/90 border ${riskStyle.border} rounded-xl p-3.5 space-y-2.5`}>
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {data.riskScore >= 50 ? (
                <ShieldAlert className="w-4 h-4 text-orange-400" />
              ) : (
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
              )}
              <span className="text-xs font-bold text-slate-200">Assessed Risk Posture</span>
            </div>
            <div className="flex items-center gap-2">
              <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${riskStyle.badge}`}>
                {data.riskLevel}
              </span>
              <span className="font-mono font-bold text-sm text-slate-100">
                {data.riskScore}
                <span className="text-slate-500 text-xs font-normal">/100</span>
              </span>
            </div>
          </div>

          <div className="w-full bg-slate-800 h-2 rounded-full overflow-hidden">
            <div
              style={{ width: `${Math.min(100, Math.max(4, data.riskScore))}%` }}
              className={`h-full bg-gradient-to-r ${riskStyle.bar} rounded-full transition-all`}
            />
          </div>

          {data.scoreDrivers.length > 0 && (
            <ul className="space-y-1 pt-1 text-[11px] text-slate-300">
              {data.scoreDrivers.map((d, i) => (
                <li key={i} className="flex items-start gap-2">
                  <span className="text-sky-400 font-bold mt-0.5">+</span>
                  <span>{renderInlineMarkdown(d)}</span>
                </li>
              ))}
            </ul>
          )}

          {data.mitigatingFactors.length > 0 && (
            <ul className="space-y-1 text-[11px] text-slate-400 border-t border-slate-800/70 pt-1.5">
              {data.mitigatingFactors.map((m, i) => (
                <li key={i} className="flex items-start gap-2">
                  <span className="text-emerald-400 font-bold mt-0.5">-</span>
                  <span>{renderInlineMarkdown(m)}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Correlated Activity Patterns */}
      {data.correlations.length > 0 && (
        <div className="space-y-2">
          <div className="flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-slate-400">
            <GitBranch className="w-3.5 h-3.5 text-amber-400" />
            <span>Correlated Activity Patterns</span>
          </div>
          <div className="space-y-2">
            {data.correlations.map((corr, idx) => (
              <div
                key={corr.correlation_id || idx}
                className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono font-bold text-sky-400 text-xs">{corr.rule_id}</span>
                  <span
                    className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded border ${
                      corr.confidence_label === 'high'
                        ? 'bg-red-950/70 text-red-300 border-red-800'
                        : 'bg-amber-950/70 text-amber-300 border-amber-800'
                    }`}
                  >
                    {corr.confidence_label} confidence
                  </span>
                </div>
                <p className="text-slate-200 font-medium">{corr.observed_relationship}</p>
                {corr.rationale && (
                  <p className="text-[11px] text-slate-400 leading-relaxed">{corr.rationale}</p>
                )}
                {corr.entities_involved?.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {corr.entities_involved.slice(0, 8).map((ent, i) => (
                      <span
                        key={i}
                        className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300 font-mono text-[10px]"
                      >
                        {ent}
                      </span>
                    ))}
                  </div>
                )}
                {corr.alternative_explanations && corr.alternative_explanations.length > 0 && (
                  <details className="text-[11px] text-slate-400 pt-1">
                    <summary className="cursor-pointer hover:text-slate-200 select-none">
                      Benign / Alternative Explanations ({corr.alternative_explanations.length})
                    </summary>
                    <ul className="list-disc pl-5 pt-1 space-y-0.5 text-slate-400">
                      {corr.alternative_explanations.map((alt, i) => (
                        <li key={i}>{alt}</li>
                      ))}
                    </ul>
                  </details>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* MITRE ATT&CK Table */}
      {data.mitreRows.length > 0 && (
        <div className="space-y-2">
          <div className="flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-slate-400">
            <Crosshair className="w-3.5 h-3.5 text-sky-400" />
            <span>MITRE ATT&amp;CK Mappings ({data.mitreRows.length})</span>
          </div>
          <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="bg-slate-900/90 border-b border-slate-800 text-slate-400 font-mono text-[10px] uppercase">
                    <th className="py-2 px-3">Technique</th>
                    <th className="py-2 px-3">Name</th>
                    <th className="py-2 px-3">Tactic</th>
                    <th className="py-2 px-3">Confidence</th>
                    <th className="py-2 px-3 text-right">Evidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-slate-200">
                  {data.mitreRows.map((cand, i) => (
                    <tr key={`${cand.technique_id}-${i}`} className="hover:bg-slate-900/50">
                      <td className="py-2 px-3">
                        <span className="font-mono font-bold text-[11px] text-sky-400 bg-sky-950/60 px-1.5 py-0.5 rounded border border-sky-800/60">
                          {cand.technique_id}
                        </span>
                      </td>
                      <td className="py-2 px-3 font-medium">{cand.technique_name}</td>
                      <td className="py-2 px-3 text-slate-400">{cand.tactic}</td>
                      <td className="py-2 px-3">
                        <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                          {cand.confidence}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-right font-mono text-[11px] text-slate-400">
                        {cand.evidence_ids.length} hit{cand.evidence_ids.length === 1 ? '' : 's'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Warnings / Errors / Fallback Formatted Text */}
      {(data.warnings.length > 0 || data.errors.length > 0) && (
        <div className="bg-amber-950/30 border border-amber-800/60 rounded-lg p-3 space-y-1 text-[11px] text-amber-200">
          {data.warnings.map((w, i) => (
            <div key={`w-${i}`}>Warning: {w}</div>
          ))}
          {data.errors.map((e, i) => (
            <div key={`e-${i}`} className="text-red-300">Error: {e}</div>
          ))}
        </div>
      )}

      {data.extraBlocks.length > 0 && (
        <div className="space-y-2 text-slate-200 leading-relaxed">
          {data.extraBlocks.map((block, idx) => {
            if (block.startsWith('### ')) {
              return (
                <h4 key={idx} className="text-sm font-bold text-slate-100">
                  {block.replace(/^###\s+/, '')}
                </h4>
              )
            }
            if (block.startsWith('- ')) {
              return (
                <ul key={idx} className="list-disc pl-5 space-y-1 text-slate-300">
                  {block.split('\n').map((li, j) => (
                    <li key={j}>{renderInlineMarkdown(li.replace(/^- /, ''))}</li>
                  ))}
                </ul>
              )
            }
            return <p key={idx}>{renderInlineMarkdown(block)}</p>
          })}
        </div>
      )}

      {/* Compact Cited Evidence Drawer */}
      {evidenceIds.length > 0 && (
        <div className="pt-2.5 border-t border-slate-800/80 space-y-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[10px] text-slate-400 font-semibold uppercase tracking-wider mr-1">
              Cited Evidence ({evidenceIds.length}):
            </span>
            {visibleEvidence.map((eid) => (
              <button
                key={eid}
                type="button"
                onClick={() => onInspectEvidence?.(eid)}
                title="Open event details in Event Explorer"
                className="bg-slate-950 text-sky-400 hover:text-sky-200 font-mono text-[10px] px-2 py-0.5 rounded border border-slate-800 hover:border-sky-500 transition"
              >
                {eid}
              </button>
            ))}
            {hiddenCount > 0 && (
              <button
                type="button"
                onClick={() => setShowAllEvidence((v) => !v)}
                className="text-[10px] font-semibold text-slate-300 hover:text-sky-300 bg-slate-800 hover:bg-slate-700 px-2 py-0.5 rounded border border-slate-700 transition"
              >
                {showAllEvidence ? 'Collapse list' : `+${hiddenCount} more`}
              </button>
            )}
          </div>
        </div>
      )}

      {data.disclaimer && (
        <p className="text-[10px] italic text-slate-500 border-t border-slate-800/50 pt-2">
          {data.disclaimer}
        </p>
      )}
    </div>
  )
}
