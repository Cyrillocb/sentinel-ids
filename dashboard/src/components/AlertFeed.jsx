// src/components/AlertFeed.jsx — flux d'alertes temps réel.
const SEV_FR = { critical:'Critique', high:'Élevée', medium:'Moyenne', low:'Faible', info:'Info' }
const ICON = { PortScan:'🛰️','SYN-Flood':'🌊','ICMP-Flood':'📶',BruteForce:'🔑',
  'BruteForce-SSH':'🔑','BruteForce-RDP':'🔑','BruteForce-Success':'🔓','ARP-Spoofing':'🎭',
  FileIntegrity:'📄','Suspicious-Process':'⚙️','Multi-Stage-Attack':'🎯','High-CPU':'🔥',
  Anomalie:'🧠',SQLi:'💉','Reverse-Shell':'🐚','Recon-Web':'🔍',XSS:'🕸️','Path-Traversal':'📂',
  LFI:'📁',RFI:'📁','Cmd-Injection':'💻','Shell-Upload':'🧨',Exploit:'🧪','Malware-C2':'🦠',
  Cryptominer:'⛏️',Policy:'📋','Stealth-Scan':'🕵️','UDP-Scan':'📡','UDP-Flood':'💥',
  'DNS-Tunnel':'🕳️','SMB1-Usage':'🗄️','SMB-Exploit':'💣' }
const TAG = { NIDS:{bg:'rgba(34,211,238,.14)',c:'#22d3ee'}, HIDS:{bg:'rgba(167,139,250,.16)',c:'#a78bfa'},
  signature:{bg:'rgba(99,102,241,.15)',c:'#a5b4fc'}, anomaly:{bg:'rgba(52,211,153,.14)',c:'#34d399'},
  correlation:{bg:'rgba(244,63,94,.14)',c:'#fda4af'} }
const SEVTAG = { critical:{bg:'rgba(244,63,94,.16)',c:'#f43f5e'}, high:{bg:'rgba(251,146,60,.16)',c:'#fb923c'},
  medium:{bg:'rgba(251,191,36,.15)',c:'#fbbf24'}, low:{bg:'rgba(56,189,248,.15)',c:'#38bdf8'},
  info:{bg:'rgba(100,116,139,.18)',c:'#94a3b8'} }
const ico = c => ICON[(c||'').split('/')[0]] || ICON[c] || '⚠️'
const Tag = ({t,label}) => <span className="tag" style={{background:t.bg,color:t.c}}>{label}</span>

export default function AlertFeed({ alerts }) {
  if (!alerts.length) return <div className="empty">En attente de détections…</div>
  return (
    <div className="feed-list">
      {alerts.slice(0,60).map(a=>(
        <div key={a.id || a.timestamp+a.category+Math.random()} className={'alert '+a.severity}>
          <div className="a-ico">{ico(a.category)}</div>
          <div className="a-body">
            <div className="a-top">
              <span className="a-cat">{a.category}</span>
              <Tag t={SEVTAG[a.severity]} label={SEV_FR[a.severity]}/>
              <Tag t={TAG[a.source]} label={a.source}/>
              <Tag t={TAG[a.method]} label={a.method}/>
            </div>
            <div className="a-msg">{a.message}</div>
            <div className="a-meta mono">
              {a.src_ip && <><b>src</b> {a.src_ip} </>}
              {a.dst_ip && <><b> dst</b> {a.dst_ip} </>}
              {a.dst_port && <><b> port</b> {a.dst_port} </>}
              {a.signature_id && <><b> {a.signature_id}</b> </>}
              {a.anomaly_score && <><b> score</b> {Number(a.anomaly_score).toFixed(2)}</>}
              <span style={{float:'right'}}>{(a.timestamp||'').split('T').pop()}</span>
            </div>
          </div>
        </div>
      ))}
    </div>
  )
}
