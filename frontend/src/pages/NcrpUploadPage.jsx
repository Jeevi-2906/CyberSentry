import { useEffect, useState } from 'react'
import { Upload, FileSpreadsheet, Download, CheckCircle2, AlertCircle } from 'lucide-react'
import { api } from '../services/api'

const TARGET_FIELDS = [
  { key: 'complaint_code', label: 'Complaint ID *' },
  { key: 'website_url', label: 'Website / URL' },
  { key: 'crime_additional_info', label: 'Crime Additional Information' },
  { key: 'suspect_details', label: 'Suspect Details' },
  { key: 'complaint_category', label: 'Category' },
  { key: 'complainant_district', label: 'District / Cyber Cell' },
  { key: 'amount_reported_inr', label: 'Amount (INR)' },
  { key: 'complaint_date', label: 'Complaint Date' },
]

export function NcrpUploadPage() {
  const [file, setFile] = useState(null)
  const [preview, setPreview] = useState(null)
  const [mapping, setMapping] = useState({})
  const [importResult, setImportResult] = useState(null)
  const [imports, setImports] = useState([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const loadImports = () => {
    api.listImports().then((r) => setImports(r.imports || [])).catch(() => {})
  }

  useEffect(() => {
    loadImports()
  }, [])

  const handleFileChange = async (e) => {
    const selected = e.target.files?.[0]
    if (!selected) return
    setFile(selected)
    setError('')
    setImportResult(null)
    setLoading(true)
    try {
      const res = await api.previewNcrp(selected)
      setPreview(res)
      setMapping(res.suggested_mapping || {})
    } catch (err) {
      setError(err.message)
      setPreview(null)
    } finally {
      setLoading(false)
    }
  }

  const handleImport = async () => {
    if (!file) return
    setError('')
    setLoading(true)
    try {
      const res = await api.importNcrp(file, mapping)
      setImportResult(res)
      loadImports()
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white flex items-center gap-2">
          <Upload className="w-5 h-5 text-cyan-400" /> Upload NCRP Complaint Data (CSV / XLSX)
        </h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Fictional demonstration ingestion pipeline: preview records, verify column mapping, preserve original upload SHA-256, extract indicators, and correlate automatically.
        </p>
      </div>

      <div className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-4">
        <label className="flex flex-col items-center justify-center border-2 border-dashed border-slate-700 hover:border-cyan-500/60 rounded-lg p-6 cursor-pointer bg-navy-950/60">
          <FileSpreadsheet className="w-8 h-8 text-cyan-400 mb-2" />
          <span className="text-sm font-medium text-slate-200">
            {file ? file.name : 'Select fictional NCRP CSV or XLSX file'}
          </span>
          <span className="text-xs text-slate-500 mt-1">
            Sample files available in sample_data/ncrp_sample_complaints.csv and .xlsx
          </span>
          <input type="file" accept=".csv,.xlsx" onChange={handleFileChange} className="hidden" />
        </label>

        {error && (
          <div className="p-3 rounded bg-red-500/10 border border-red-500/40 text-red-300 text-xs flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" /> {error}
          </div>
        )}
      </div>

      {preview && (
        <div className="bg-navy-900 border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-white">
                Preview &amp; Column Mapping ({preview.total_rows} row(s), {preview.file_type.toUpperCase()})
              </h3>
              <p className="text-xs text-slate-400">Auto-recognized columns can be adjusted manually below before importing.</p>
            </div>
            <button
              onClick={handleImport}
              disabled={loading}
              className="px-4 py-2 rounded-md bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-semibold text-white"
            >
              {loading ? 'Processing...' : 'Confirm & Import into MySQL'}
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            {TARGET_FIELDS.map((tf) => (
              <div key={tf.key}>
                <label className="block text-slate-400 mb-1">{tf.label}</label>
                <select
                  value={mapping[tf.key] || ''}
                  onChange={(e) => setMapping({ ...mapping, [tf.key]: e.target.value || null })}
                  className="w-full px-2.5 py-1.5 bg-navy-950 border border-slate-700 rounded text-white"
                >
                  <option value="">-- Unmapped --</option>
                  {preview.headers.map((h) => (
                    <option key={h} value={h}>{h}</option>
                  ))}
                </select>
              </div>
            ))}
          </div>

          <div className="overflow-x-auto border border-slate-800 rounded">
            <table className="w-full text-left text-xs">
              <thead className="bg-navy-950 text-slate-400">
                <tr>
                  {preview.headers.map((h) => (
                    <th key={h} className="px-3 py-2 border-b border-slate-800">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {preview.preview_rows.slice(0, 6).map((row, idx) => (
                  <tr key={idx}>
                    {preview.headers.map((h) => (
                      <td key={h} className="px-3 py-2 text-slate-300 max-w-xs truncate">{row[h]}</td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {importResult && (
        <div className="bg-navy-900 border border-emerald-500/40 rounded-lg p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-emerald-300 text-sm font-semibold">
              <CheckCircle2 className="w-4 h-4" /> Import Complete: {importResult.import_code}
            </div>
            <button
              onClick={() => api.downloadImportSummary(importResult.import_id, importResult.import_code)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300"
            >
              <Download className="w-3.5 h-3.5" /> Download Import Summary
            </button>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-6 gap-3 text-xs font-mono">
            <div className="bg-navy-950 p-2.5 rounded border border-slate-800">Total: {importResult.total_records}</div>
            <div className="bg-navy-950 p-2.5 rounded border border-emerald-500/30 text-emerald-300">Success: {importResult.successful_records}</div>
            <div className="bg-navy-950 p-2.5 rounded border border-yellow-500/30 text-yellow-300">Skipped (Dup): {importResult.skipped_records}</div>
            <div className="bg-navy-950 p-2.5 rounded border border-red-500/30 text-red-300">Failed: {importResult.failed_records}</div>
            <div className="bg-navy-950 p-2.5 rounded border border-cyan-500/30 text-cyan-300">Indicators: {importResult.total_indicators_extracted}</div>
            <div className="bg-navy-950 p-2.5 rounded border border-orange-500/30 text-orange-300">Matches: {importResult.total_correlations}</div>
          </div>
          <p className="text-[11px] font-mono text-slate-400 break-all">Preserved Upload SHA-256: {importResult.file_sha256}</p>
        </div>
      )}

      <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3">
        <h3 className="text-sm font-semibold text-white">Previous NCRP Complaint Imports</h3>
        {imports.length === 0 ? (
          <p className="text-xs text-slate-500">No CSV/XLSX files imported yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-3">Import ID</th>
                  <th className="py-2 pr-3">File</th>
                  <th className="py-2 pr-3">Total / OK / Skip / Fail</th>
                  <th className="py-2 pr-3">File SHA-256</th>
                  <th className="py-2 text-right">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {imports.map((imp) => (
                  <tr key={imp.id}>
                    <td className="py-2 pr-3 font-mono text-cyan-300">{imp.import_code}</td>
                    <td className="py-2 pr-3 text-slate-200">{imp.filename}</td>
                    <td className="py-2 pr-3 font-mono text-slate-300">
                      {imp.total_records} / {imp.successful_records} / {imp.skipped_records} / {imp.failed_records}
                    </td>
                    <td className="py-2 pr-3 font-mono text-slate-400">{imp.file_sha256.slice(0, 20)}...</td>
                    <td className="py-2 text-right">
                      <button
                        onClick={() => api.downloadImportSummary(imp.id, imp.import_code)}
                        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300"
                      >
                        Download
                      </button>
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
