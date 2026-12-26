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
  crypto_wallet: { background: '#2e1025', border: '2px solid #ec4899', color: '#fbcfe8' },
  payment_gateway: { background: '#291509', border: '2px solid #fb923c', color: '#ffedd5' },
  phone: { background: '#09241b', border: '2px solid #22c55e', color: '#bbf7d0' },
  email: { background: '#1e1035', border: '2px solid #a855f7', color: '#e9d5ff' },
  social: { background: '#0e293b', border: '2px solid #06b6d4', color: '#cffafe' },
  complaint: { background: '#311014', border: '2px solid #ef4444', color: '#fecaca' },
  ip_address: { background: '#1e293b', border: '2px solid #94a3b8', color: '#e2e8f0' },
  nameserver: { background: '#1e293b', border: '2px solid #64748b', color: '#cbd5e1' },
  ssl_certificate: { background: '#132a1b', border: '2px solid #4ade80', color: '#dcfce7' },
  hosting: { background: '#172554', border: '2px solid #60a5fa', color: '#dbeafe' },
}

export function FraudNetworkPage() {
  const [rawGraph, setRawGraph] = useState(null)
  const [selectedNode, setSelectedNode] = useState(null)
  const [selectedEdge, setSelectedEdge] = useState(null)
  const [nodeFilter, setNodeFilter] = useState('all')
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

  if (loading) return <div className="text-sm text-slate-400">Building persistent NetworkX infrastructure &amp; fraud graph...</div>

  const visibleRawNodes = (rawGraph?.nodes || []).filter(
    (n) => nodeFilter === 'all' || n.node_type === nodeFilter || n.node_type === 'website'
  )
  const visibleNodeIds = new Set(visibleRawNodes.map((n) => n.id))

  const nodes = visibleRawNodes.map((n) => ({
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
      minWidth: '145px',
    },
  }))

  const edges = (rawGraph?.edges || [])
    .filter((e) => visibleNodeIds.has(e.source) && visibleNodeIds.has(e.target))
    .map((e) => ({
      id: e.id,
      source: e.source,
      target: e.target,
      label: e.evidence_label,
      labelStyle: { fill: '#cbd5e1', fontSize: 10 },
      labelBgStyle: { fill: '#0b1220', fillOpacity: 0.9 },
      style: {
        stroke: e.relationship_type === 'similar_website' ? '#22d3ee' : e.relationship_type === 'related_complaint' ? '#ef4444' : '#f97316',
        strokeWidth: e.relationship_type === 'similar_website' ? 2.2 : 1.5,
      },
      data: e,
    }))

  const nodeTypes = Array.from(new Set((rawGraph?.nodes || []).map((n) => n.node_type)))

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white flex items-center gap-2">
            <Share2 className="w-5 h-5 text-cyan-400" /> Infrastructure &amp; Fraud Network Graph
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Persistent NetworkX relationship graph connecting domains, IPs, complaints, UPIs, contacts, social handles, gateways, SSL, and campaigns
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={nodeFilter}
            onChange={(e) => setNodeFilter(e.target.value)}
            className="px-3 py-1.5 bg-navy-900 border border-slate-700 rounded text-xs text-white"
          >
            <option value="all">All Node Types</option>
            {nodeTypes.map((nt) => (
              <option key={nt} value={nt}>Websites + {nt}</option>
            ))}
          </select>
          <button
            onClick={loadGraph}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh Network
          </button>
        </div>
      </div>

      <DisclaimerBanner text={rawGraph?.disclaimer} />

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
          <h3 className="text-sm font-semibold text-white">Node / Edge Details</h3>
          {selectedNode && (
            <div className="space-y-2 text-xs">
              <div className="text-[11px] uppercase text-cyan-400 font-semibold">{selectedNode.node_type}</div>
              <div className="font-mono text-sm text-white break-all">{selectedNode.label}</div>
              {selectedNode.website_name && <div className="text-slate-400">{selectedNode.website_name}</div>}
              {selectedNode.intelligence_status && (
                <div className="text-blue-300 font-mono">Status: {selectedNode.intelligence_status}</div>
              )}
              {selectedNode.risk_level && (
                <div className="flex items-center gap-2 pt-1">
                  <RiskBadge level={selectedNode.risk_level} />
                  <span className="font-mono text-slate-300">Score: {selectedNode.risk_score}</span>
                </div>
              )}
              {selectedNode.cluster_code && (
                <div className="p-2 rounded bg-navy-950 border border-slate-800 font-mono text-cyan-300">
                  Persistent Cluster: {selectedNode.cluster_code}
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
              <div className="text-[11px] uppercase text-orange-400 font-semibold">{selectedEdge.relationship_type}</div>
              <div className="font-mono text-slate-200 break-all">{selectedEdge.source}</div>
              <div className="text-cyan-400">↔</div>
              <div className="font-mono text-slate-200 break-all">{selectedEdge.target}</div>
              <div className="p-2.5 rounded bg-navy-950 border border-slate-800 text-slate-200 space-y-1">
                <div>{selectedEdge.evidence_label}</div>
                <div className="text-[11px] text-slate-400">Confidence: {selectedEdge.confidence}</div>
                <div className="text-[11px] text-slate-400">Source: {selectedEdge.source_name}</div>
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="bg-navy-900 border border-slate-800 rounded-lg p-4 space-y-3">
        <h3 className="text-sm font-semibold text-white">Persistent Fraud Campaign Clusters</h3>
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
                <div className="text-xs font-mono text-slate-300">Domains: {camp.websites.join(', ')}</div>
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
