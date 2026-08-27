// src/App.jsx — tableau de bord principal de SENTINEL-IDS.
import { useMemo, useState } from 'react'
import { useIdsStream } from './useIdsStream.js'
import Topology from './components/Topology.jsx'
import AlertFeed from './components/AlertFeed.jsx'
import { SeverityDonut, CategoryBars, Timeline } from './components/Charts.jsx'

function Kpi({ value, label, color }) {
  return <div className="kpi" style={{ '--accent': color }}>
    <div className="v">{value}</div><div className="l">{label}</div></div>
}

export default function App() {
  const [mode, setMode] = useState('demo')
  const { alerts, conn } = useIdsStream(mode)

  const k = useMemo(() => ({
    total: alerts.length,
    crit: alerts.filter(a=>a.severity==='critical').length,
    nids: alerts.filter(a=>a.source==='NIDS').length,
    hids: alerts.filter(a=>a.source==='HIDS').length,
    src: new Set(alerts.map(a=>a.src_ip).filter(Boolean)).size,
    rate: alerts.filter(a=>Date.parse(a.timestamp) > Date.now()-60000).length,
  }), [alerts])

  return (
    <>
      <header>
        <div className="logo">S</div>
        <div>
          <div className="htitle">SENTINEL-IDS <span style={{color:'var(--muted)',fontWeight:500}}>· Poste de supervision</span></div>
          <div className="hsub">Signature + Anomalie · NIDS + HIDS · réseau LAN-TP</div>
        </div>
        <div className="spacer"/>
        <div className="status"><span className={'dot'+(conn.ok?'':' off')}/>{conn.txt}</div>
        <div className="toggle">
          <button className={mode==='demo'?'on':''} onClick={()=>setMode('demo')}>Démo</button>
          <button className={mode==='live'?'on':''} onClick={()=>setMode('live')}>Temps réel</button>
        </div>
      </header>

      <div className="kpis">
        <Kpi value={k.total} label="Alertes totales" color="var(--indigo)"/>
        <Kpi value={k.crit} label="Critiques" color="var(--crit)"/>
        <Kpi value={k.nids} label="Détections NIDS" color="var(--cyan)"/>
        <Kpi value={k.hids} label="Détections HIDS" color="var(--violet)"/>
        <Kpi value={k.src} label="Sources uniques" color="var(--med)"/>
        <Kpi value={k.rate} label="Alertes / min" color="var(--ok)"/>
      </div>

      <div className="grid">
        <div className="panel">
          <div className="ph"><span className="ico"/><h3>Topologie du réseau LAN-TP</h3>
            <span className="badge">surveillance active</span></div>
          <Topology lastAlert={alerts[0]}/>
        </div>
        <div className="panel feed">
          <div className="ph"><span className="ico" style={{background:'var(--crit)'}}/>
            <h3>Flux d'alertes en temps réel</h3><span className="badge">{alerts.length} alertes</span></div>
          <AlertFeed alerts={alerts}/>
        </div>
        <div className="panel">
          <div className="ph"><span className="ico" style={{background:'var(--med)'}}/><h3>Répartition par sévérité</h3></div>
          <SeverityDonut alerts={alerts}/>
        </div>
        <div className="panel">
          <div className="ph"><span className="ico" style={{background:'var(--cyan)'}}/><h3>Top catégories d'attaque</h3></div>
          <CategoryBars alerts={alerts}/>
        </div>
      </div>

      <div className="panel full">
        <div className="ph"><span className="ico" style={{background:'var(--violet)'}}/><h3>Chronologie des détections</h3>
          <span className="badge"><span style={{color:'var(--cyan)'}}>■</span> NIDS &nbsp;
            <span style={{color:'var(--violet)'}}>■</span> HIDS</span></div>
        <Timeline alerts={alerts}/>
      </div>
    </>
  )
}
