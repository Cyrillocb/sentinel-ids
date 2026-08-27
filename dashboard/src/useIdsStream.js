// src/useIdsStream.js — hook temps réel : WebSocket vers le manager + mode démo.
import { useEffect, useRef, useState, useCallback } from 'react'

const SCENARIOS = [
  {source:'NIDS',method:'signature',category:'PortScan',severity:'high',signature_id:'SID-1001',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.20',message:'Balayage de ports depuis 192.168.56.40 (72 ports/5s)'},
  {source:'NIDS',method:'signature',category:'BruteForce',severity:'high',signature_id:'SID-1004',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.20',dst_port:22,message:'Force brute sur 192.168.56.20:22 — 14 tentatives'},
  {source:'HIDS',method:'signature',category:'BruteForce-SSH',severity:'high',signature_id:'SID-3002',
   src_ip:'192.168.56.40',message:'Force brute SSH : 9 échecs depuis 192.168.56.40 (user=root)'},
  {source:'NIDS',method:'signature',category:'SYN-Flood',severity:'critical',signature_id:'SID-1002',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.30',dst_port:80,message:'Inondation SYN vers 192.168.56.30:80 — 512 SYN/3s'},
  {source:'NIDS',method:'signature',category:'ARP-Spoofing',severity:'critical',signature_id:'SID-1005',
   src_ip:'192.168.56.1',message:"Empoisonnement ARP : 192.168.56.1 change de MAC (MITM)"},
  {source:'NIDS',method:'anomaly',category:'Anomalie/PortScan',severity:'high',anomaly_score:0.94,
   src_ip:'192.168.56.40',dst_port:445,message:'Flux anormal « PortScan » (score=0.94) -> port 445'},
  {source:'HIDS',method:'signature',category:'FileIntegrity',severity:'high',signature_id:'SID-3001',
   src_ip:'192.168.56.20',message:'Fichier MODIFIÉ : /etc/passwd (SHA-256 changé)'},
  {source:'HIDS',method:'signature',category:'Suspicious-Process',severity:'high',signature_id:'SID-3004',
   src_ip:'192.168.56.30',message:"Processus offensif : 'mimikatz' (pid=4821)"},
  {source:'HIDS',method:'signature',category:'BruteForce-RDP',severity:'high',signature_id:'SID-3005',
   src_ip:'192.168.56.40',message:'Force brute Windows : 11 échecs (EventID 4625)'},
  {source:'NIDS',method:'signature',category:'Stealth-Scan',severity:'high',signature_id:'SID-1006',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.20',message:'Scan furtif XMAS depuis 192.168.56.40 (12 ports)'},
  {source:'NIDS',method:'signature',category:'UDP-Scan',severity:'high',signature_id:'SID-1007',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.20',message:'Balayage UDP depuis 192.168.56.40 (18 ports)'},
  {source:'NIDS',method:'signature',category:'UDP-Flood',severity:'critical',signature_id:'SID-1008',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.20',dst_port:53,message:'Inondation UDP vers 192.168.56.20 — 250 paquets/3s'},
  {source:'NIDS',method:'signature',category:'DNS-Tunnel',severity:'high',signature_id:'SID-1011',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.20',dst_port:53,message:'Tunneling DNS suspecté depuis 192.168.56.40'},
  {source:'NIDS',method:'signature',category:'SMB1-Usage',severity:'medium',signature_id:'SID-1009',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.20',dst_port:445,message:'Utilisation SMBv1 (EternalBlue) depuis 192.168.56.40'},
  {source:'NIDS',method:'signature',category:'SMB-Exploit',severity:'critical',signature_id:'SID-1010',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.20',dst_port:445,message:'Exploitation SMB (MS17-010) depuis 192.168.56.40'},
  {source:'NIDS',method:'signature',category:'Recon-Web',severity:'medium',signature_id:'SID-2101',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.10',dst_port:8081,message:"Outil sqlmap détecté depuis 192.168.56.40"},
  {source:'NIDS',method:'signature',category:'SQLi',severity:'high',signature_id:'SID-2002',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.10',dst_port:8081,message:'Injection SQL de type UNION détectée'},
  {source:'NIDS',method:'signature',category:'XSS',severity:'high',signature_id:'SID-2301',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.10',dst_port:8081,message:'Cross-Site Scripting (balise script) détecté'},
  {source:'NIDS',method:'signature',category:'LFI',severity:'high',signature_id:'SID-2401',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.10',dst_port:8081,message:'Inclusion de fichier local (/etc/passwd)'},
  {source:'NIDS',method:'signature',category:'Cmd-Injection',severity:'critical',signature_id:'SID-2502',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.10',dst_port:8081,message:'Injection de commande $(id) détectée'},
  {source:'NIDS',method:'signature',category:'Shell-Upload',severity:'critical',signature_id:'SID-2601',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.10',dst_port:8081,message:'Webshell PHP (eval) détecté'},
  {source:'NIDS',method:'signature',category:'Exploit',severity:'critical',signature_id:'SID-2701',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.10',dst_port:8081,message:'Log4Shell (JNDI/LDAP) détecté'},
  {source:'NIDS',method:'signature',category:'Reverse-Shell',severity:'critical',signature_id:'SID-2801',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.10',dst_port:8081,message:'Reverse shell bash (/dev/tcp) détecté'},
  {source:'NIDS',method:'signature',category:'Malware-C2',severity:'high',signature_id:'SID-2909',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.10',dst_port:8081,message:'Charge utile Meterpreter détectée'},
  {source:'NIDS',method:'signature',category:'Cryptominer',severity:'high',signature_id:'SID-2910',
   src_ip:'192.168.56.40',dst_ip:'192.168.56.10',dst_port:8081,message:'Trafic de minage (Stratum) détecté'},
  {source:'HIDS',method:'signature',category:'BruteForce-Success',severity:'critical',signature_id:'SID-3003',
   src_ip:'192.168.56.40',message:"Connexion RÉUSSIE après une série d'échecs — compromission probable"},
  {source:'NIDS',method:'correlation',category:'Multi-Stage-Attack',severity:'critical',
   src_ip:'192.168.56.40',message:'Attaque confirmée NIDS+HIDS sur 192.168.56.40 — PortScan, BruteForce'},
]

export function useIdsStream(mode) {
  const [alerts, setAlerts] = useState([])
  const [conn, setConn] = useState({ ok: true, txt: 'Démo active' })
  const wsRef = useRef(null)
  const timerRef = useRef(null)
  const idxRef = useRef(0)

  const push = useCallback(a => setAlerts(prev => [a, ...prev].slice(0, 400)), [])
  const reset = useCallback(() => setAlerts([]), [])

  useEffect(() => {
    reset()
    if (mode === 'demo') {
      setConn({ ok: true, txt: 'Démo active' })
      const tick = () => {
        const base = SCENARIOS[idxRef.current++ % SCENARIOS.length]
        push({ ...base, timestamp: new Date().toISOString().slice(0, 23) })
        timerRef.current = setTimeout(tick, 900 + Math.random() * 1300)
      }
      tick()
      return () => clearTimeout(timerRef.current)
    }
    // mode live : WebSocket
    const host = window.location.hostname || '192.168.56.10'
    setConn({ ok: false, txt: 'Connexion…' })
    const ws = new WebSocket(`ws://${host}:8000/ws`)
    wsRef.current = ws
    ws.onopen = () => setConn({ ok: true, txt: 'Connecté · ' + host })
    ws.onclose = () => setConn({ ok: false, txt: 'Manager injoignable' })
    ws.onerror = () => setConn({ ok: false, txt: 'Manager injoignable' })
    ws.onmessage = ev => {
      const m = JSON.parse(ev.data)
      if (m.type === 'snapshot') (m.alerts || []).forEach(push)
      else if (m.type === 'alert') push(m.data)
    }
    return () => ws.close()
  }, [mode, push, reset])

  return { alerts, conn }
}
