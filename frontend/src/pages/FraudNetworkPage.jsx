import { useEffect, useState } from 'react'
import ReactFlow, { Background, Controls, MiniMap } from 'reactflow'
import 'reactflow/dist/style.css'
import { Share2, RefreshCw } from 'lucide-react'
import { api } from '../services/api'
import { RiskBadge } from '../components/RiskBadge'
import { DisclaimerBanner } from '../components/DisclaimerBanner'

const NODE_STYLES = {
  website: { background: '#0c2340', border: '2px solid #38bdf8', color: '#f8fafc' },
  upi: { background: '#2a1608', border: '2px solid #f97316', color: '#fed7aa' },
  payment_ref: { background: '#251e06', border: '2px solid #eab308', color: '#fef08a' },
  phone: { background: '#09241b', border: '2px solid #22c55e', color: '#bbf7d0' },
  email: { background: '#1e1035', border: '2px solid #a855f7', color: '#e9d5ff' },
}

export function FraudNetworkPage() {
  const [rawGraph, setRawGraph] = useState(null)
  const [selectedNode, setSelectedNode] = useState(null)
  const [selectedEdge, setSelectedEdge] = useState(null)
  const [loading, setLoading] = useState(true)

  const loadGraph = () => {
    setLoading(true)
    api
      .fraudNetworkGraph()
      .then((res) => {
        setRawGraph(res)
        if (res.nodes?.length > 0) setSelectedNode(res.nodes[0])
      })
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    loadGraph()
  }, [])

  if (loading) return <div className="text-sm text-slate-400">Building NetworkX fraud relationship graph...</div>

  const nodes = (rawGraph?.nodes || []).map((n) => ({
    id: n.id,
    position: n.position,
    data: {
      label: (
        <div className="text-center">
          <div className="text-[10px] uppercase tracking-wider opacity-75">{n.node_type}</div>
          <div className="text-xs font-mono font-semibold">{n.label}</div>
        </div>
      ),
      raw: n,
    },
    style: {
      ...(NODE_STYLES[n.node_type] || NODE_STYLES.website),
      borderRadius: n.node_type === 'website' ? '8px' : '999px',
      padding: '8px 12px',
      minWidth: '150px',
    },
  }))

  const edges = (rawGraph?.edges || []).map((e) => ({
    id: e.id,
    source: e.source,
    target: e.target,
    label: e.evidence_label,
    labelStyle: { fill: '#cbd5e1', fontSize: 10 },
    labelBgStyle: { fill: '#0b1220', fillOpacity: 0.9 },
    style: {
      stroke: e.relationship_type === 'dna_similarity' ? '#22d3ee' : '#f97316',
      strokeWidth: e.relationship_type === 'dna_similarity' ? 2.2 : 1.5,
    },
    data: e,
  }))

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white flex items-center gap-2">
            <Share2 className="w-5 h-5 text-cyan-400" /> Fraud Network &amp; Campaign Discovery
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            NetworkX connected-component clustering linking websites, UPI IDs, phones, emails, and Scam DNA similarity
          </p>
        </div>
        <button
          onClick={loadGraph}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Refresh Network
        </button>
      </div>

      <DisclaimerBanner text={rawGraph?.disclaimer} />

      <div className="flex flex-wrap gap-3 text-xs">
        <span className="px-2.5 py-1 rounded bg-[#0c2340] border border-[#38bdf8] text-slate-100">Website Node</span>
        <span className="px-2.5 py-1 rounded bg-[#2a1608] border border-[#f97316] text-orange-200">UPI ID Node</span>
        <span className="px-2.5 py-1 rounded bg-[#251e06] border border-[#eab308] text-yellow-200">Payment Ref Node</span>
        <span className="px-2.5 py-1 rounded bg-[#09241b] border border-[#22c55e] text-green-200">Phone Node</span>
        <span className="px-2.5 py-1 rounded bg-[#1e1035] border border-[#a855f7] text-purple-200">Email Node</span>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-5">
        <div className="lg:col-span-3 h-[520px] bg-navy-900 border border-slate-800 rounded-lg overflow-hidden">
          {nodes.length === 0 ? (
            <div className="h-full flex items-center justify-center text-sm text-slate-500">
              Scan websites in Website Investigation to visualize the fraud network graph.
            </div>
          ) : (
            <ReactFlow
              nodes={nodes}
              edges={edges}
              fitView
              onNodeClick={(_, node) => {
                setSelectedNode(node.data.raw)
                setSelectedEdge(null)
              }}
              onEdgeClick={(_, edge) => {
                setSelectedEdge(edge.data)
                setSelectedNode(null)
              }}
            >
              <Background color="#1e293b" gap={20} />
              <Controls />
              <MiniMap nodeColor="#38bdf8" maskColor="rgba(7,11,20,0.75)" />
            </ReactFlow>
          )}
        </div>

        <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-4">
          <h3 className="text-sm font-semibold text-white">Node / Connection Inspector</h3>
          {selectedNode && (
            <div className="space-y-2 text-xs">
              <div className="text-[11px] uppercase text-cyan-400 font-semibold">{selectedNode.node_type}</div>
              <div className="font-mono text-sm text-white break-all">{selectedNode.label}</div>
              {selectedNode.website_name && <div className="text-slate-400">{selectedNode.website_name}</div>}
              {selectedNode.risk_level && (
                <div className="flex items-center gap-2 pt-1">
                  <RiskBadge level={selectedNode.risk_level} />
                  <span className="font-mono text-slate-300">Score: {selectedNode.risk_score}</span>
                </div>
              )}
              {selectedNode.cluster_code && (
                <div className="p-2 rounded bg-navy-950 border border-slate-800 font-mono text-cyan-300">
                  Cluster: {selectedNode.cluster_code}
                </div>
              )}
              {selectedNode.shared_across_sites?.length > 0 && (
                <div>
                  <p className="text-slate-400 mb-1">Seen on website(s):</p>
                  <ul className="list-disc list-inside font-mono text-slate-200">
                    {selectedNode.shared_across_sites.map((s) => (
                      <li key={s}>{s}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
          {selectedEdge && (
            <div className="space-y-2 text-xs">
              <div className="text-[11px] uppercase text-orange-400 font-semibold">Connection Evidence</div>
              <div className="font-mono text-slate-200 break-all">{selectedEdge.source}</div>
              <div className="text-cyan-400">↔</div>
              <div className="font-mono text-slate-200 break-all">{selectedEdge.target}</div>
              <div className="p-2.5 rounded bg-navy-950 border border-slate-800 text-slate-200">
                {selectedEdge.evidence_label}
              </div>
            </div>
          )}
          {!selectedNode && !selectedEdge && (
            <p className="text-xs text-slate-500">Click any node or edge in the graph to inspect evidence.</p>
          )}
        </div>
      </div>

      <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3">
        <h3 className="text-sm font-semibold text-white">Discovered Fraud Campaign Clusters</h3>
        {(rawGraph?.campaigns || []).length === 0 ? (
          <p className="text-xs text-slate-500">No multi-website clusters discovered yet.</p>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {rawGraph.campaigns.map((camp) => (
              <div key={camp.campaign_code} className="bg-navy-950 border border-slate-800 rounded-md p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs text-cyan-400 font-bold">{camp.campaign_code}</span>
                  <RiskBadge level={camp.cluster_risk_level} />
                </div>
                <h4 className="text-sm font-semibold text-white">{camp.campaign_name}</h4>
                <p className="text-xs text-slate-400">{camp.summary}</p>
                <div className="text-xs font-mono text-slate-300">
                  Domains: {camp.websites.join(', ')}
                </div>
                <div className="text-xs font-mono text-orange-300">
                  Shared Indicators: {camp.shared_indicators.join(', ') || 'DNA Similarity Links'}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
