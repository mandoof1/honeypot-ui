import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Download, ExternalLink, X } from 'lucide-react'
import { api } from '../services/api'
import { saveBlob } from '../lib/download'
import { formatBytes } from '../lib/format'
import { clean, cleanLine } from '../lib/text'
import ConfirmDialog from './ConfirmDialog'
import CopyButton from './CopyButton'

/** Files of an archive that are rendered, and how deep archives in archives go. */
const INSIDE_CAP = 60
const INSIDE_DEPTH = 6

/** Indicator rows rendered per group before the reader asks for the rest. */
const INDICATOR_CAP = 50

/*
 * Payload detail.
 *
 * Renders one sample's static-analysis report, built to read top-down: what
 * the file is, what it can do, who it talks to, what it was built with, and
 * every session it arrived in. Every claim the analyser hedges (a family
 * hint, a forgeable build path) is shown hedged.
 */

function Block({ title, note, children }) {
  return (
    <section className="border-t border-line px-4 py-3.5">
      <div className="flex items-baseline justify-between gap-3">
        <h3 className="eyebrow">{title}</h3>
        {note && <span className="text-[12px] text-paper-3">{note}</span>}
      </div>
      <div className="mt-2.5">{children}</div>
    </section>
  )
}

function Fact({ label, children, mono = true, title }) {
  return (
    <div className="min-w-0">
      <dt className="eyebrow">{label}</dt>
      <dd className={`mt-1 break-words text-[13px] text-paper ${mono ? 'readout' : ''}`} title={title}>
        {children}
      </dd>
    </div>
  )
}

function Hash({ label, value }) {
  if (!value) return null
  return (
    <div className="flex items-center gap-2">
      <span className="eyebrow w-16 shrink-0">{label}</span>
      <span className="readout min-w-0 flex-1 truncate text-[12px] text-paper-2" title={value}>{cleanLine(value)}</span>
      <CopyButton value={value} label={`Copy ${label}`} />
    </div>
  )
}

function Techniques({ items }) {
  if (!items?.length) return null
  return (
    <ul className="mt-2 space-y-1">
      {items.map((cap, i) => {
        const t = cap.technique
        return (
          <li key={cap.id || i} className="flex items-baseline gap-2 text-[13px]">
            <span className="min-w-0 flex-1 text-paper">{clean(cap.label)}</span>
            {t?.id && (
              <a href={`https://attack.mitre.org/techniques/${t.id.replace('.', '/')}/`}
                target="_blank" rel="noreferrer noopener"
                className="readout shrink-0 text-[12px] text-paper-3 hover:text-paper">
                {t.id}
              </a>
            )}
          </li>
        )
      })}
    </ul>
  )
}

const IOC_GROUPS = [
  ['ips', 'Addresses', (i) => i.port ? `${i.value}:${i.port}` : i.value],
  ['domains', 'Domains', (i) => i.value],
  ['urls', 'URLs', (i) => i.value],
  ['mining_pools', 'Mining pools', (i) => i.value],
  ['wallets', 'Wallets', (i) => `${i.currency} ${i.value}`],
  ['c2_channels', 'Operator channels', (i) => i.value],
  ['ssh_keys', 'SSH keys', (i) => `${i.type} ${i.fingerprint}`],
  ['emails', 'Emails', (i) => i.value],
  ['user_agents', 'User agents', (i) => i.value],
]

function IndicatorGroup({ label, items, render }) {
  const [expanded, setExpanded] = useState(false)
  const shown = expanded ? items : items.slice(0, INDICATOR_CAP)
  return (
    <div>
      <p className="eyebrow mb-1 text-paper-3">{label}</p>
      <ul className="space-y-0.5">
        {shown.map((item, i) => (
          <li key={i} className="readout flex items-baseline gap-2 break-all text-[12px] text-paper-2">
            <span className="min-w-0 flex-1">{clean(render(item))}</span>
            {item.scope === 'private' && <span className="shrink-0 text-[12px] text-paper-3">private</span>}
            {item.origin && item.origin !== 'strings' && (
              <span className="shrink-0 text-[12px] text-paper-3" title="Where in the file this was found">{clean(item.origin)}</span>
            )}
          </li>
        ))}
      </ul>
      {items.length > shown.length && (
        <button type="button" onClick={() => setExpanded(true)} className="mt-1 text-[12px] font-medium text-paper-2 hover:text-paper">
          Show all {items.length.toLocaleString()}
        </button>
      )}
    </div>
  )
}

function Indicators({ indicators }) {
  if (!indicators) return null
  const groups = IOC_GROUPS.filter(([key]) => indicators[key]?.length)
  if (!groups.length) return <p className="text-[13px] text-paper-3">None recovered.</p>
  return (
    <div className="space-y-3">
      {groups.map(([key, label, render]) => (
        <IndicatorGroup key={key} label={label} items={indicators[key]} render={render} />
      ))}
    </div>
  )
}

function Sections({ sections }) {
  const notable = (sections || []).filter((s) => s.entropy != null).slice(0, 12)
  if (!notable.length) return null
  return (
    <div className="mt-2 overflow-x-auto">
      <table className="w-full text-left text-[12px]">
        <thead><tr className="text-paper-3">
          <th className="eyebrow py-1 pr-3 font-normal">Section</th>
          <th className="eyebrow py-1 pr-3 font-normal">Size</th>
          <th className="eyebrow py-1 font-normal">Entropy</th>
        </tr></thead>
        <tbody>
          {notable.map((s, i) => (
            <tr key={i} className="border-t border-line">
              <td className="readout py-1 pr-3 text-paper-2">{clean(s.name) || '(unnamed)'}</td>
              <td className="readout py-1 pr-3 tabular-nums text-paper-3">{(s.size ?? s.raw_size ?? 0).toLocaleString()}</td>
              <td className={`readout py-1 tabular-nums ${s.entropy >= 7.2 ? 'text-s3' : 'text-paper-3'}`}>{s.entropy?.toFixed(2)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

/** What each file of an archive is, and what it can do; again for archives in it. */
function Inside({ archive, depth = 0 }) {
  const files = archive.extracted || []
  const missed = (archive.not_extracted || 0) + (archive.not_analysed || 0) + Math.max(0, files.length - INSIDE_CAP)
  if (depth > INSIDE_DEPTH || (!files.length && !missed)) return null
  return (
    <div className={depth ? 'mt-1.5 border-l border-line pl-3' : 'mt-3'} data-testid="archive-inside">
      {depth === 0 && files.length > 0 && <p className="eyebrow mb-1 text-paper-3">Analysed files</p>}
      <ul className="space-y-2">
        {files.slice(0, INSIDE_CAP).map((file, i) => (
          <li key={i} className="text-[12px]">
            <p className="flex flex-wrap items-baseline gap-x-2">
              <span className="readout min-w-0 break-all text-paper">{cleanLine(file.name) || '(unnamed)'}</span>
              <span className="text-paper-3">{clean(file.file_type?.label || file.file_type?.kind || 'unknown type')}</span>
              {(file.family?.family || file.inferred_kind) && (
                <span className="tag" style={{ color: 'var(--color-s3)' }} title="A heuristic match, not a verdict">
                  {clean(file.family?.family || String(file.inferred_kind?.kind || file.inferred_kind))}
                </span>
              )}
            </p>
            {file.hashes?.sha256 && <Hash label="SHA-256" value={file.hashes.sha256} />}
            <Techniques items={[...(file.script?.behaviours || []), ...(file.pe?.capabilities || [])].slice(0, 12)} />
            {file.elf && !file.elf.error && (
              <p className="text-paper-3">
                {cleanLine([file.elf.architecture, file.elf.linking, ...(file.elf.capabilities || [])].filter(Boolean).join(' · '))}
              </p>
            )}
            {file.error && <p className="text-paper-3">Not analysed: {clean(file.error)}</p>}
            {file.archive && <Inside archive={file.archive} depth={depth + 1} />}
          </li>
        ))}
      </ul>
      {missed > 0 && (
        <p className="mt-1.5 text-[12px] text-paper-3">
          {missed.toLocaleString()} more file{missed === 1 ? ' was' : 's were'} not looked into.
        </p>
      )}
    </div>
  )
}

function KeyValues({ data, limit = 12 }) {
  const entries = Object.entries(data || {}).slice(0, limit)
  if (!entries.length) return null
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-[12px]">
      {entries.map(([key, value]) => (
        <div key={key} className="contents">
          <dt className="eyebrow text-paper-3">{cleanLine(key)}</dt>
          <dd className="readout break-words text-paper-2">{clean(String(value))}</dd>
        </div>
      ))}
    </dl>
  )
}

export default function PayloadDetail({ detail, canDownload, onClose }) {
  const [confirming, setConfirming] = useState(false)
  const [downloading, setDownloading] = useState(false)
  const [downloadError, setDownloadError] = useState(null)
  const a = detail.analysis || {}
  const elf = a.elf
  const pe = a.pe
  const script = a.script
  const archive = a.archive

  const download = async () => {
    setDownloading(true)
    setDownloadError(null)
    try {
      const { blob, filename } = await api.payloads.download(detail.sha256)
      saveBlob(blob, filename)
      setConfirming(false)
    } catch (err) {
      setDownloadError(err.message || 'The sample could not be downloaded.')
    } finally {
      setDownloading(false)
    }
  }

  return (
    <div className="flex h-full flex-col overflow-y-auto">
      <header className="flex items-start justify-between gap-3 px-4 pb-3 pt-4">
        <div className="min-w-0">
          <h2 className="text-[15px] font-semibold text-paper">
            {clean(detail.summary || detail.file_type || 'Sample')}
          </h2>
          <p className="mt-1 flex flex-wrap items-center gap-1.5">
            {detail.family && <span className="tag" style={{ color: 'var(--color-s3)' }}>{clean(detail.family)}</span>}
            <span className="tag" style={{ color: 'var(--color-paper-3)' }}>{detail.analysis_status}</span>
            {detail.analysis?.file_type?.basis === 'heuristic' && (
              <span className="tag" style={{ color: 'var(--color-paper-3)' }} title="Type inferred from content, not a magic number">by content</span>
            )}
          </p>
        </div>
        {onClose && (
          <button type="button" onClick={onClose} aria-label="Close" className="shrink-0 rounded-[3px] p-1 text-paper-3 hover:text-paper lg:hidden">
            <X className="h-5 w-5" strokeWidth={1.75} />
          </button>
        )}
      </header>

      {/* This is live malware. One click used to save it, with only a
          tooltip to say so. It now asks first, and says what the file is. */}
      {canDownload && (
        <div className="mx-4 mb-1">
          <button
            type="button"
            className="control"
            onClick={() => { setDownloadError(null); setConfirming(true) }}
            disabled={!detail.content_available}
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />Download sample…
          </button>
          {!detail.content_available && (
            <p className="mt-1 text-[12px] text-paper-3">
              No content is stored for this sample; only its hash was captured.
            </p>
          )}
        </div>
      )}

      {confirming && (
        <ConfirmDialog
          title="Download a live malware sample?"
          confirmLabel={downloading ? 'Downloading…' : 'Download sample'}
          acknowledge="I understand this file is live malware and I will handle it on an isolated machine."
          busy={downloading}
          error={downloadError}
          onConfirm={download}
          onCancel={() => setConfirming(false)}
        >
          <p>
            This saves the captured file to this computer exactly as the attacker uploaded it.
            It is not defanged, renamed, archived or password-protected.
          </p>
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 rounded-[3px] border border-line bg-ink-0 p-3 text-[12px]">
            <dt className="eyebrow">Type</dt>
            <dd className="text-paper">{cleanLine(detail.file_type || detail.file_kind || 'Unknown')}</dd>
            {detail.family && (
              <>
                <dt className="eyebrow">Resembles</dt>
                <dd className="text-paper">{cleanLine(detail.family)} (heuristic)</dd>
              </>
            )}
            <dt className="eyebrow">Size</dt>
            <dd className="readout text-paper">{formatBytes(detail.size ?? 0)}</dd>
            <dt className="eyebrow">SHA-256</dt>
            <dd className="readout break-all text-paper">{cleanLine(detail.sha256)}</dd>
          </dl>
          <p>
            Opening or running it can compromise the machine it is on, and security software may
            quarantine it or raise an alert. The download is recorded in the audit log under your
            account.
          </p>
        </ConfirmDialog>
      )}

      <dl className="grid grid-cols-2 gap-x-4 gap-y-3 border-t border-line px-4 py-3.5">
        <Fact label="Type" mono={false}>{clean(detail.file_type || detail.file_kind || 'Unknown')}</Fact>
        <Fact label="Size">{(detail.size ?? 0).toLocaleString()} bytes</Fact>
        <Fact label="Entropy" title="Bits per byte; ~8 means encrypted or packed">
          {typeof a.entropy === 'number' ? a.entropy.toFixed(2) : '—'}
        </Fact>
        <Fact label="Seen in">{detail.sessions_seen} session{detail.sessions_seen === 1 ? '' : 's'}</Fact>
      </dl>

      <Block title="Hashes">
        <div className="space-y-1.5">
          <Hash label="SHA-256" value={detail.sha256} />
          <Hash label="SHA-1" value={detail.sha1} />
          <Hash label="MD5" value={detail.md5} />
          {pe?.imphash && <Hash label="imphash" value={pe.imphash} />}
        </div>
      </Block>

      {detail.analysis_status === 'failed' && (
        <Block title="Analysis">
          <p className="text-[13px] text-paper-2">This sample could not be analysed: {clean(detail.analysis_error) || 'unknown error'}.</p>
        </Block>
      )}
      {detail.analysis_status === 'metadata_only' && (
        <Block title="Analysis">
          <p className="text-[13px] text-paper-2">Only this file's hash was captured — its bytes were over the forwarding budget — so there is no static report. The hash and the sessions below are still recorded.</p>
        </Block>
      )}

      {a.notable?.length > 0 && (
        <Block title="Notable">
          <ul className="space-y-1">
            {a.notable.map((note, i) => (
              <li key={i} className="flex items-baseline gap-2 text-[13px] text-paper">
                <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-s3" aria-hidden="true" />
                <span className="min-w-0">{clean(note)}</span>
              </li>
            ))}
          </ul>
        </Block>
      )}

      {detail.family && a.family && (
        <Block title="Family" note={`${Math.round((a.family.confidence || 0) * 100)}% · heuristic`}>
          <p className="text-[13px] text-paper-2">
            Resembles <span className="text-paper">{clean(a.family.family)}</span> ({clean(a.family.kind)}). This is a heuristic match on {a.family.evidence?.length || 0} marker(s), not a verdict:
          </p>
          <div className="mt-1.5 flex flex-wrap gap-1">
            {(a.family.evidence || []).map((e, i) => (
              <span key={i} className="readout rounded-[3px] bg-ink-2 px-1.5 py-0.5 text-[12px] text-paper-3">{clean(e)}</span>
            ))}
          </div>
        </Block>
      )}

      {elf && !elf.error && (
        <Block title="ELF binary">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2">
            <Fact label="Architecture" mono={false}>{elf.architecture}</Fact>
            <Fact label="Linking" mono={false}>{elf.linking}{elf.stripped ? ', stripped' : ''}</Fact>
          </dl>
          {elf.capabilities?.length > 0 && (
            <p className="mt-2 flex flex-wrap gap-1">
              {elf.capabilities.map((c) => <span key={c} className="tag" style={{ color: 'var(--color-s2)' }}>{cleanLine(c)}</span>)}
            </p>
          )}
          {elf.libraries?.length > 0 && (
            <p className="mt-2 text-[12px] text-paper-3">Links: <span className="readout text-paper-2">{clean(elf.libraries.join(', '))}</span></p>
          )}
          {elf.build && Object.keys(elf.build).length > 0 && (
            <div className="mt-2">
              <p className="eyebrow mb-1 text-paper-3">Build fingerprints <span className="normal-case">(forgeable)</span></p>
              <KeyValues data={elf.build} />
            </div>
          )}
          <Sections sections={elf.sections} />
        </Block>
      )}

      {pe && !pe.error && (
        <Block title="Windows PE">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2">
            <Fact label="Architecture" mono={false}>{pe.architecture}{pe.dotnet ? ' · .NET' : ''}</Fact>
            <Fact label="Subsystem" mono={false}>{pe.subsystem}</Fact>
            {pe.compile_time && <Fact label="Compiled">{pe.compile_time.slice(0, 10)}</Fact>}
            {pe.rich_hash && <Fact label="Rich hash">{pe.rich_hash.slice(0, 16)}…</Fact>}
          </dl>
          {pe.compile_time_note && <p className="mt-1.5 text-[12px] text-s3">Compile time {pe.compile_time_note}</p>}
          {pe.pdb_path && (
            <p className="mt-2 text-[12px] text-paper-3">Build path <span className="normal-case">(forgeable)</span>: <span className="readout break-all text-paper-2">{clean(pe.pdb_path)}</span></p>
          )}
          <Techniques items={pe.capabilities} />
          {pe.version_info && Object.keys(pe.version_info).length > 0 && (
            <div className="mt-2"><p className="eyebrow mb-1 text-paper-3">Version resource</p><KeyValues data={pe.version_info} /></div>
          )}
        </Block>
      )}

      {script && (
        <Block title="Script"
          note={script.obfuscation?.layers ? `${script.obfuscation.layers} obfuscation layer(s)` : undefined}>
          {script.obfuscation?.encodings?.length > 0 && (
            <p className="mb-2 text-[12px] text-paper-3">
              Unwrapped: {script.obfuscation.encodings.join(', ')} (depth {script.obfuscation.max_depth})
            </p>
          )}
          {script.behaviours?.length > 0 ? (
            <Techniques items={script.behaviours} />
          ) : (
            <p className="text-[13px] text-paper-3">No notable behaviours matched.</p>
          )}
        </Block>
      )}

      {archive && (
        <Block title="Archive" note={`${archive.member_count || 0} file(s)`}>
          <ul className="space-y-0.5">
            {(archive.members || []).slice(0, 30).map((m, i) => (
              <li key={i} className="readout flex items-baseline justify-between gap-3 text-[12px]">
                <span className="min-w-0 truncate text-paper-2" title={clean(m.name)}>{clean(m.name)}</span>
                <span className="shrink-0 tabular-nums text-paper-3">{(m.size || 0).toLocaleString()}</span>
              </li>
            ))}
          </ul>
          {(archive.member_count || archive.members?.length || 0) > 30 && (
            <p className="mt-1 text-[12px] text-paper-3">The first 30 are listed.</p>
          )}
          <Inside archive={archive} />
        </Block>
      )}

      <Block title="Indicators" note={a.indicator_count ? String(a.indicator_count) : undefined}>
        <Indicators indicators={a.indicators} />
      </Block>

      <Block title="Sessions" note={String(detail.sessions?.length || 0)}>
        {detail.sessions?.length ? (
          <ul className="space-y-1.5">
            {detail.sessions.map((s) => (
              <li key={`${s.session_id}:${s.filename}`} className="group flex items-baseline gap-2 rounded-[3px] px-1.5 py-1 -mx-1.5 transition-colors hover:bg-ink-2">
                <Link
                  to={`/attackers/${encodeURIComponent(s.attacker_ip)}`}
                  className="readout shrink-0 text-[12px] text-paper-2 hover:underline"
                  title="Everything this address has done"
                >
                  {clean(s.attacker_ip)}
                </Link>
                <Link
                  to={`/sessions?session=${s.session_id}`}
                  className="flex min-w-0 flex-1 items-baseline gap-2"
                >
                  <span className="min-w-0 flex-1 truncate text-[12px] text-paper-3" title={clean(s.remote_path || s.filename)}>
                    {clean(s.source)} · {clean(s.remote_path || s.filename)}
                  </span>
                  <ExternalLink className="h-3 w-3 shrink-0 text-paper-3 opacity-0 transition-opacity group-hover:opacity-100" strokeWidth={2} />
                </Link>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-[13px] text-paper-3">No sessions linked.</p>
        )}
      </Block>
    </div>
  )
}
