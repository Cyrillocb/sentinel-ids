// src/components/Charts.jsx — donut sévérité, barres catégories, timeline (recharts).
import { useMemo } from 'react'
import { PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, ResponsiveContainer, Tooltip } from 'recharts'

const SEV = ['critical','high','medium','low','info']
const SEV_COLOR = { critical:'#f43f5e', high:'#fb923c', medium:'#fbbf24', low:'#38bdf8', info:'#64748b' }
const SEV_FR = { critical:'Critique', high:'Élevée', medium:'Moyenne', low:'Faible', info:'Info' }

export function SeverityDonut({ alerts }) {
  const data = useMemo(() => {
    const c = Object.fromEntries(SEV.map(s=>[s,0]))
    alerts.forEach(a => c[a.severity] = (c[a.severity]||0)+1)
    return SEV.map(s=>({ name:SEV_FR[s], key:s, value:c[s] }))
  }, [alerts])
  const total = data.reduce((x,d)=>x+d.value,0)
  return (
    <div style={{display:'flex',gap:18,alignItems:'center'}}>
      <div style={{width:150,height:150,position:'relative'}}>
        <ResponsiveContainer>
          <PieChart>
            <Pie data={data} dataKey="value" innerRadius={44} outerRadius={62} paddingAngle={2} stroke="none">
              {data.map(d=><Cell key={d.key} fill={SEV_COLOR[d.key]}/>)}
            </Pie>
          </PieChart>
        </ResponsiveContainer>
        <div style={{position:'absolute',inset:0,display:'grid',placeItems:'center',pointerEvents:'none'}}>
          <div style={{textAlign:'center'}}>
            <div style={{fontSize:22,fontWeight:700}}>{total}</div>
            <div style={{fontSize:9,color:'var(--muted)'}}>ALERTES</div>
          </div>
        </div>
      </div>
      <div className="legend">
        {data.map(d=>(
          <div className="li" key={d.key}><span className="sw" style={{background:SEV_COLOR[d.key]}}/>
            {d.name}<b style={{marginLeft:'auto',color:'#cbd5e1'}}>{d.value}</b></div>
        ))}
      </div>
    </div>
  )
}

export function CategoryBars({ alerts }) {
  const top = useMemo(() => {
    const c = {}; alerts.forEach(a => c[a.category]=(c[a.category]||0)+1)
    return Object.entries(c).sort((a,b)=>b[1]-a[1]).slice(0,7)
  }, [alerts])
  const max = top.length ? top[0][1] : 1
  if (!top.length) return <div className="empty">—</div>
  return top.map(([k,v])=>(
    <div className="bar-row" key={k}>
      <div className="nm">{k}</div>
      <div className="bar-track"><div className="bar-fill" style={{width:(v/max*100)+'%'}}/></div>
      <div className="ct">{v}</div>
    </div>
  ))
}

export function Timeline({ alerts }) {
  const data = useMemo(() => {
    const now = Date.now(), span = 120000, buckets = 30
    const arr = Array.from({length:buckets}, (_,i)=>({ i, NIDS:0, HIDS:0 }))
    alerts.forEach(a=>{
      const t = Date.parse(a.timestamp) || now
      const idx = Math.floor((t-(now-span))/span*buckets)
      if (idx>=0 && idx<buckets) arr[idx][a.source==='HIDS'?'HIDS':'NIDS']++
    })
    return arr
  }, [alerts])
  return (
    <ResponsiveContainer width="100%" height={170}>
      <BarChart data={data} stackOffset="none">
        <XAxis dataKey="i" hide/><YAxis hide/>
        <Tooltip contentStyle={{background:'#0b1220',border:'1px solid #243049',borderRadius:8,fontSize:12}}/>
        <Bar dataKey="NIDS" stackId="s" fill="#22d3ee" radius={[2,2,0,0]}/>
        <Bar dataKey="HIDS" stackId="s" fill="#a78bfa" radius={[2,2,0,0]}/>
      </BarChart>
    </ResponsiveContainer>
  )
}
