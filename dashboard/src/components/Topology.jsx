// src/components/Topology.jsx — carte animée du LAN-TP (élément signature).
// Réseau local plat : passerelle -> switch -> tous les hôtes. Aucun hôte n'est
// un relais des autres ; le switch est le seul point de commutation réel.
import { useEffect, useRef } from 'react'

const HOSTS = [
  { id:'gw', ip:'192.168.56.1', name:'Passerelle', role:'routeur', x:300, y:34, emoji:'🌐' },
  { id:'kali', ip:'192.168.56.40', name:'Kali', role:'attaquant', x:60, y:266, emoji:'💀' },
  { id:'ids', ip:'192.168.56.10', name:'IDS / Manager', role:'supervision', x:220, y:266, emoji:'🛡️' },
  { id:'ubuntu', ip:'192.168.56.20', name:'Ubuntu', role:'cible · HIDS', x:380, y:266, emoji:'🐧' },
  { id:'win', ip:'192.168.56.30', name:'Windows', role:'cible · HIDS', x:540, y:266, emoji:'🪟' },
]
const SWITCH = { x:300, y:150 }
const SEV = { critical:'#f43f5e', high:'#fb923c', medium:'#fbbf24', low:'#38bdf8', info:'#64748b' }
const byIp = ip => HOSTS.find(h => h.ip === ip)
const byId = id => HOSTS.find(h => h.id === id)
const catKey = c => (c||'').split('/')[0]
function hostBySensor(sid){
  // repli pour les alertes HIDS locales sans src_ip (nécessaire en mode Temps réel)
  if (!sid) return null
  sid = sid.toLowerCase()
  if (sid.includes('target-ubuntu') || sid.includes('ubuntu')) return byId('ubuntu')
  if (sid.includes('target-2') || sid.includes('windows')) return byId('win')
  if (sid.includes('nids')) return byId('ids')
  return null
}
function pulseHalo(svg,id,color,dashed){
  const halo = svg.querySelector('#halo-'+id); if(!halo) return
  halo.setAttribute('stroke',color)
  halo.setAttribute('stroke-dasharray',dashed?'3 3':'')
  halo.animate([{opacity:.9,r:30},{opacity:0,r:dashed?42:52}],{duration:dashed?1300:1100})
}

export default function Topology({ lastAlert }) {
  const svgRef = useRef(null)
  useEffect(() => {
    if (!lastAlert || !svgRef.current) return
    const svg = svgRef.current
    const src = byIp(lastAlert.src_ip) || hostBySensor(lastAlert.sensor_id)
    const tgt = byIp(lastAlert.dst_ip)
    const color = SEV[lastAlert.severity] || '#f43f5e'
    const sev = SEV[lastAlert.severity] ? lastAlert.severity : 'info'

    if (src && tgt && src !== tgt) {
      // trajectoire réseau connue src -> switch -> cible (le trafic passe
      // réellement par le switch, seul point de commutation du LAN-TP)
      pulseHalo(svg, src.id, color, false)
      pulseHalo(svg, tgt.id, color, false)
      pulseHalo(svg, 'switch', color, false)
      const ns = 'http://www.w3.org/2000/svg'
      const g = document.createElementNS(ns,'g')
      const sx = SWITCH.x, sy = SWITCH.y
      const d = `M${src.x},${src.y} L${sx},${sy} L${tgt.x},${tgt.y}`

      const path = document.createElementNS(ns,'path')
      path.setAttribute('d',d)
      path.setAttribute('fill','none')
      path.setAttribute('stroke',color); path.setAttribute('stroke-width','2.5')
      path.setAttribute('stroke-dasharray','7 5')
      path.setAttribute('marker-end',`url(#arrow-${sev})`)
      g.appendChild(path)
      path.animate([{opacity:0},{opacity:.95,offset:.1},{opacity:.95,offset:.8},{opacity:0}],{duration:1600})
      path.animate([{strokeDashoffset:0},{strokeDashoffset:-24}],{duration:900,iterations:2})

      const label = document.createElementNS(ns,'text')
      label.setAttribute('x',sx); label.setAttribute('y',sy-30)
      label.setAttribute('text-anchor','middle'); label.setAttribute('font-size','10.5')
      label.setAttribute('font-weight','700'); label.setAttribute('fill',color)
      label.textContent = catKey(lastAlert.category) || lastAlert.category || ''
      g.appendChild(label)
      label.animate([{opacity:0,transform:'translateY(4px)'},{opacity:1,offset:.15},{opacity:1,offset:.75},{opacity:0}],
        {duration:1600})

      const p = document.createElementNS(ns,'circle')
      p.setAttribute('r','5'); p.setAttribute('fill',color)
      p.setAttribute('style',`filter:drop-shadow(0 0 5px ${color})`)
      const motion = document.createElementNS(ns,'animateMotion')
      motion.setAttribute('dur','1.1s'); motion.setAttribute('fill','freeze')
      motion.setAttribute('path',d)
      p.appendChild(motion)
      g.appendChild(p)

      svg.appendChild(g)
      setTimeout(()=>g.remove(),1650)
    } else if (src) {
      pulseHalo(svg, src.id, color, true)
    } else if (tgt) {
      pulseHalo(svg, tgt.id, color, false)
    }
  }, [lastAlert])

  return (
    <svg ref={svgRef} viewBox="0 0 620 340" style={{width:'100%'}}>
      <defs>
        {Object.entries(SEV).map(([k,c])=>(
          <marker key={k} id={`arrow-${k}`} viewBox="0 0 10 10" refX="9" refY="5"
            markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M0,0L10,5L0,10z" fill={c}/>
          </marker>
        ))}
      </defs>
      <line x1={byId('gw').x} y1={byId('gw').y} x2={SWITCH.x} y2={SWITCH.y} stroke="#243049" strokeWidth="2"/>
      {['kali','ids','ubuntu','win'].map(id=>{const h=byId(id);
        return <line key={id} x1={SWITCH.x} y1={SWITCH.y} x2={h.x} y2={h.y} stroke="#243049" strokeWidth="2"/>})}
      {HOSTS.map(h=>{
        const atk=h.id==='kali', ids=h.id==='ids'
        const fill=atk?'#2a1420':ids?'#101a30':'#0d1626'
        const stroke=atk?'#f43f5e':ids?'#6366f1':'#243049'
        return (<g key={h.id}>
          <circle cx={h.x} cy={h.y} r="30" fill={fill} stroke={stroke} strokeWidth="2"/>
          <circle id={'halo-'+h.id} cx={h.x} cy={h.y} r="30" fill="none" stroke={stroke} strokeWidth="2" opacity="0"/>
          <text x={h.x} y={h.y+5} textAnchor="middle" fontSize="20">{h.emoji}</text>
          <text className="node-label" x={h.x} y={h.y+48} textAnchor="middle">{h.name}</text>
          <text className="node-ip" x={h.x} y={h.y+62} textAnchor="middle">{h.ip}</text>
          <text className="node-role" x={h.x} y={h.y+74} textAnchor="middle">{h.role}</text>
        </g>)
      })}
      {/* switch : équipement réseau (pas un hôte) -- seul point de commutation réel du LAN-TP */}
      <g>
        <rect x={SWITCH.x-46} y={SWITCH.y-20} width="92" height="40" rx="7" fill="#0d1626" stroke="#38bdf8" strokeWidth="2"/>
        <circle id="halo-switch" cx={SWITCH.x} cy={SWITCH.y} r="34" fill="none" stroke="#38bdf8" strokeWidth="2" opacity="0"/>
        {[0,1,2,3,4].map(i=>(
          <rect key={i} x={SWITCH.x-41+i*18} y={SWITCH.y+13} width="10" height="8" rx="1.5"
            fill="#1e293b" stroke="#38bdf8" strokeWidth="1"/>
        ))}
        <text x={SWITCH.x} y={SWITCH.y-2} textAnchor="middle" fontSize="9.5" fontWeight="700"
          fill="#7dd3fc" letterSpacing="1">SWITCH</text>
        <text className="node-label" x={SWITCH.x} y={SWITCH.y+48} textAnchor="middle">Switch réseau</text>
        <text className="node-ip" x={SWITCH.x} y={SWITCH.y+62} textAnchor="middle">192.168.56.0/24</text>
        <text className="node-role" x={SWITCH.x} y={SWITCH.y+74} textAnchor="middle">Commutateur (couche 2)</text>
      </g>
    </svg>
  )
}
