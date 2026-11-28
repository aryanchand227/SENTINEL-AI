import React, { useState, useRef, useEffect } from 'react'
import {
  Send,
  Terminal,
  Activity,
  Shield,
  AlertTriangle,
  FileText,
} from 'lucide-react'
import type { MessageItem, Finding } from '../types'
import { AssistantMessageContent } from './AssistantMessageContent'

interface ChatAssistantProps {
  messages: MessageItem[]
  loading: boolean
  errorMsg: string | null
  activeInvestigationId: string | null
  activeFindings: Finding[]
  activeEvidenceIds: string[]
  followUpSuggestions?: string[]
  onSendMessage: (query: string) => Promise<void>
  onGenerateReport: (format: 'pdf' | 'json' | 'csv') => Promise<void>
  reportGenerating: boolean
  onInspectEvidence?: (evidenceId: string) => void
}

export const ChatAssistant: React.FC<ChatAssistantProps> = ({
  messages,
  loading,
  errorMsg,
  activeInvestigationId,
  activeFindings,
  activeEvidenceIds,
  followUpSuggestions,
  onSendMessage,
  onGenerateReport,
  reportGenerating,
  onInspectEvidence,
}) => {
  const [inputMessage, setInputMessage] = useState('')
  const messagesEndRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [messages, loading])

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!inputMessage.trim() || loading) return
    const text = inputMessage
    setInputMessage('')
    onSendMessage(text)
  }

  const exampleQueries = [
    'Find accounts with failed logins in the last 24 hours.',
    'Show failed logins or PowerShell activity in the last 12 hours.',
    'Show recent IAM credential manager events in the last 24 hours.',
    'Show suspicious PowerShell execution with encoded commands.',
  ]

  const latestAssistantFollowUps = [...messages]
    .reverse()
    .find((m) => m.role === 'assistant' && m.metadata?.follow_up_suggestions?.length)
    ?.metadata?.follow_up_suggestions

  const activeFollowUps =
    followUpSuggestions && followUpSuggestions.length > 0
      ? followUpSuggestions
      : latestAssistantFollowUps && latestAssistantFollowUps.length > 0
      ? latestAssistantFollowUps
      : [
          'Show failed logins or PowerShell activity in the last 12 hours.',
          'Show recent IAM credential manager events in the last 24 hours.',
          'Generate a report for this investigation.',
        ]

  const handleSuggestionClick = (sug: string) => {
    if (loading || reportGenerating) return
    if (/^generate\s+a\s+report/i.test(sug.trim())) {
      if (activeInvestigationId) {
        onGenerateReport('pdf')
      }
      return
    }
    onSendMessage(sug)
  }

  return (
    <div className="flex flex-col h-full bg-slate-950">
      {/* Top Investigation Status Bar */}
      <div className="px-6 py-2.5 bg-slate-900 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1.5 text-sky-400 font-medium">
            <Terminal className="w-4 h-4" />
            <span>Investigation Scope:</span>
            <span className="font-mono text-slate-100">
              {activeInvestigationId || 'No active case (query to initialize)'}
            </span>
          </div>

          {activeFindings.length > 0 && (
            <span className="bg-red-950 text-red-300 border border-red-800 px-2 py-0.5 rounded text-[11px] font-semibold">
              {activeFindings.length} Correlated Finding{activeFindings.length > 1 ? 's' : ''}
            </span>
          )}

          {activeEvidenceIds.length > 0 && (
            <span className="bg-sky-950 text-sky-300 border border-sky-800 px-2 py-0.5 rounded text-[11px] font-mono">
              {activeEvidenceIds.length} Verified Evidence Records
            </span>
          )}
        </div>

        {/* Quick Report Trigger */}
        {activeInvestigationId && (
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onGenerateReport('pdf')}
              disabled={reportGenerating}
              className="flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-sky-400 border border-slate-700 px-2.5 py-1 rounded text-xs font-semibold transition disabled:opacity-50"
            >
              <FileText className="w-3.5 h-3.5" />
              <span>Export PDF</span>
            </button>
            <button
              type="button"
              onClick={() => onGenerateReport('json')}
              disabled={reportGenerating}
              className="flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 px-2.5 py-1 rounded text-xs font-semibold transition disabled:opacity-50"
            >
              <span>Export JSON</span>
            </button>
          </div>
        )}
      </div>

      {/* Error Banner */}
      {errorMsg && (
        <div className="bg-red-950 border-b border-red-800 px-6 py-2 text-red-300 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Messages Stream */}
      <div className="flex-1 overflow-y-auto p-6 space-y-5">
        {messages.length === 0 && (
          <div className="text-center py-14 max-w-2xl mx-auto space-y-4">
            <div className="w-12 h-12 rounded-xl bg-slate-900 border border-slate-800 flex items-center justify-center mx-auto text-sky-400 shadow-lg shadow-sky-950/30">
              <Shield className="w-6 h-6" />
            </div>
            <h2 className="text-lg font-bold text-slate-100">
              Conversational SIEM Assistant Ready
            </h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Ask natural-language SOC inquiries to search security telemetry, evaluate multi-turn attack hypotheses, verify forensic evidence, and generate immutable incident reports.
            </p>

            <div className="pt-2">
              <span className="text-[11px] uppercase font-mono tracking-wider text-slate-400 block mb-2.5">
                Example Analyst Inquiries
              </span>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-left">
                {exampleQueries.map((query, i) => (
                  <button
                    key={i}
                    type="button"
                    onClick={() => onSendMessage(query)}
                    className="bg-slate-900 hover:bg-slate-800/90 border border-slate-800 hover:border-sky-500/50 text-sky-300 text-xs px-3.5 py-2.5 rounded-xl transition flex items-start gap-2"
                  >
                    <Terminal className="w-3.5 h-3.5 text-sky-500 shrink-0 mt-0.5" />
                    <span>{query}</span>
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}

        {messages.map((m) => {
          const isUser = m.role === 'user'

          return (
            <div
              key={m.id}
              className={`flex flex-col ${isUser ? 'items-end' : 'items-start'} w-full`}
            >
              <div
                className={`rounded-2xl p-4 leading-relaxed ${
                  isUser
                    ? 'max-w-[80%] bg-blue-600/20 border border-blue-500/40 text-blue-100'
                    : 'w-full max-w-4xl bg-slate-900/95 border border-slate-800 text-slate-100 shadow-xl'
                }`}
              >
                {/* Header tag */}
                <div className="flex items-center justify-between gap-4 mb-3 pb-2 border-b border-slate-800/80 text-[11px] font-mono">
                  <div className="flex items-center gap-2">
                    <span
                      className={`w-2 h-2 rounded-full ${
                        isUser ? 'bg-blue-400' : 'bg-sky-400'
                      }`}
                    />
                    <span className={isUser ? 'text-blue-300 font-bold' : 'text-sky-400 font-bold'}>
                      {isUser ? 'SOC Analyst' : 'SENTINEL AI (LangGraph)'}
                    </span>
                  </div>
                  <span className="text-slate-400 text-[10px]">
                    {new Date(m.created_at).toLocaleTimeString()}
                  </span>
                </div>

                {/* Content */}
                {isUser ? (
                  <div className="text-sm font-medium text-slate-100 whitespace-pre-wrap">
                    {m.content}
                  </div>
                ) : (
                  <AssistantMessageContent
                    message={m}
                    onInspectEvidence={onInspectEvidence}
                    onSendMessage={onSendMessage}
                  />
                )}
              </div>
            </div>
          )
        })}

        {loading && (
          <div className="flex items-center gap-3 text-sky-400 text-xs bg-slate-900/80 border border-slate-800 p-3.5 rounded-xl max-w-md shadow-md">
            <Activity className="w-4 h-4 animate-spin text-sky-400 shrink-0" />
            <div className="flex flex-col">
              <span className="font-semibold text-slate-200">Executing LangGraph Workflow...</span>
              <span className="text-[11px] text-slate-400">
                Planning intent, compiling SQS, executing SIEM search, and mapping ATT&amp;CK
              </span>
            </div>
          </div>
        )}

        <div ref={messagesEndRef} />
      </div>

      {/* Input Bar & Suggestions */}
      <div className="p-4 bg-slate-900 border-t border-slate-800 space-y-3">
        {/* Contextual Quick Follow-up Suggestions */}
        <div className="flex flex-wrap gap-2 text-xs">
          {activeFollowUps.map((sug, i) => {
            const isReportAction = /^generate\s+a\s+report/i.test(sug.trim())
            if (isReportAction && !activeInvestigationId) return null
            return (
              <button
                key={i}
                type="button"
                onClick={() => handleSuggestionClick(sug)}
                disabled={loading || reportGenerating}
                className={`text-[11px] px-2.5 py-1 rounded-full transition disabled:opacity-50 border ${
                  isReportAction
                    ? 'bg-sky-950/60 hover:bg-sky-900/70 border-sky-700/70 text-sky-300 font-medium'
                    : 'bg-slate-800/80 hover:bg-slate-700/80 border-slate-700/60 text-slate-300'
                }`}
              >
                {isReportAction ? `📄 ${sug}` : `↳ ${sug}`}
              </button>
            )
          })}
        </div>

        {/* Text Input Form */}
        <form onSubmit={handleSubmit} className="flex gap-2">
          <input
            id="chat-query-input"
            name="chatQuery"
            aria-label="Ask a SOC investigation question"
            type="text"
            value={inputMessage}
            onChange={(e) => setInputMessage(e.target.value)}
            placeholder="Ask an investigation question (e.g. 'Show failed logins or PowerShell activity', 'Check IAM events')..."
            disabled={loading}
            className="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-4 py-2.5 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-sky-500 transition disabled:opacity-60"
          />
          <button
            type="submit"
            disabled={loading || !inputMessage.trim()}
            className="flex items-center gap-1.5 bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold px-4 py-2.5 rounded-lg transition disabled:opacity-50 disabled:cursor-not-allowed shadow-md shadow-sky-950"
          >
            <Send className="w-3.5 h-3.5" />
            <span>Investigate</span>
          </button>
        </form>
      </div>
    </div>
  )
}
