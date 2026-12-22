// Supabase Edge Function « leo-web » — v2 : + action quiz (10 questions préparées par un modèle plus fiable).
// v1 : Léo cherche sur Internet (et la météo, gratuite).
// - météo : Open-Meteo (gratuit, sans clé) ;
// - le reste : recherche web d'OpenAI (Responses API, outil web_search, ~1 à 1,5 centime par recherche),
//   avec un plafond par jour et par famille pour ne jamais exploser la facture.
// Sécurité : chaque requête doit venir d'un iPad relié à la famille (jeton d'appareil de la mémoire, haché en base).
// Rien n'est stocké. Secrets utilisés : OPENAI_API_KEY (déjà là), SUPABASE_URL / clé service (déjà là).
// Réglable : secret facultatif WEB_DAILY_MAX (défaut 30 recherches web par jour et par famille).
const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
}
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, 'Content-Type': 'application/json' } })
class Http extends Error { constructor(public status: number, msg: string) { super(msg) } }
const env = (k: string) => (Deno.env.get(k) || '').trim()
const enc = new TextEncoder()
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('')
const sha = async (t: string) => hex(await crypto.subtle.digest('SHA-256', enc.encode(t)))
const now = () => new Date().toISOString()
const texte = (v: unknown, n: number) => String(v ?? '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, n)

// ---------- signature (même secret que les autres fonctions de Léo) ----------
function base() {
  const url = env('SUPABASE_URL'), cle = env('SUPABASE_SERVICE_ROLE_KEY') || env('SUPABASE_SECRET_KEY')
  if (!url || !cle) throw new Error('accès à la base indisponible')
  const h: Record<string, string> = { apikey: cle, 'Content-Type': 'application/json' }
  if (!cle.startsWith('sb_')) h.Authorization = `Bearer ${cle}`
  return { url, h }
}
async function rest(path: string, init: RequestInit = {}, prefer = '') {
  const b = base()
  const r = await fetch(`${b.url}/rest/v1/${path}`, { ...init, headers: { ...b.h, ...(prefer ? { Prefer: prefer } : {}) } })
  const t = await r.text()
  if (!r.ok) throw new Error('base : ' + t.slice(0, 200))
  return t ? JSON.parse(t) : null
}
const coups = new Map<string, number[]>()
function limite(cle: string, n: number, ms: number) {
  const t = Date.now(), l = (coups.get(cle) || []).filter(x => t - x < ms)
  if (l.length >= n) return false
  l.push(t); coups.set(cle, l); return true
}

// ---------- appareil relié (même jeton que la mémoire) ----------
async function famille(b: Record<string, any>) {
  const tok = String(b.token || '')
  if (!/^[A-Za-z0-9_-]{40,64}$/.test(tok)) throw new Http(401, 'iPad non relié : active la mémoire dans l’Espace parent')
  const d = (await rest(`leo_devices?token_hash=eq.${await sha('dev|' + tok)}&revoked_at=is.null&select=id,family,expires_at`))[0]
  if (!d || Date.parse(d.expires_at) < Date.now()) throw new Http(401, 'iPad non relié ou expiré : réactive la mémoire dans l’Espace parent')
  if (!limite('f|' + d.family, 40, 60_000)) throw new Http(429, 'trop de demandes, attends un peu')
  return d.family as string
}


// ---------- plafond par jour (par famille) ----------
const jour = new Map<string, { d: string; n: number }>()
function quota(fam: string) {
  const max = Number(env('WEB_DAILY_MAX')) || 30, d = new Date().toISOString().slice(0, 10)
  const q = jour.get(fam); const c = q && q.d === d ? q : { d, n: 0 }
  if (c.n >= max) return false
  c.n++; jour.set(fam, c); return true
}

// ---------- météo (gratuit) ----------
const MAISON = { nom: 'Châteauneuf-les-Martigues', lat: 43.3833, lon: 5.1653 }
const CIEL: Record<number, string> = { 0: 'grand soleil', 1: 'plutôt ensoleillé', 2: 'quelques nuages', 3: 'couvert', 45: 'brouillard', 48: 'brouillard givrant', 51: 'bruine', 53: 'bruine', 55: 'forte bruine', 61: 'petite pluie', 63: 'pluie', 65: 'forte pluie', 71: 'un peu de neige', 73: 'neige', 75: 'forte neige', 80: 'averses', 81: 'averses', 82: 'grosses averses', 95: 'orages', 96: 'orages avec grêle', 99: 'gros orages avec grêle' }
async function meteo(lieu: string) {
  let p = MAISON
  if (lieu && !/maison|ici|chez nous|chateauneuf|châteauneuf/i.test(lieu)) {
    const g = await (await fetch('https://geocoding-api.open-meteo.com/v1/search?' + new URLSearchParams({ name: lieu, count: '1', language: 'fr' }))).json()
    const x = (g.results || [])[0]; if (!x) throw new Http(404, 'je ne trouve pas la ville « ' + lieu + ' »')
    p = { nom: x.name + (x.country && x.country !== 'France' ? ' (' + x.country + ')' : ''), lat: x.latitude, lon: x.longitude }
  }
  const q = new URLSearchParams({ latitude: String(p.lat), longitude: String(p.lon), current: 'temperature_2m,weather_code,wind_speed_10m', daily: 'weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max', timezone: 'Europe/Paris', forecast_days: '3' })
  const d = await (await fetch('https://api.open-meteo.com/v1/forecast?' + q)).json()
  if (!d.current) throw new Http(502, 'météo indisponible pour le moment')
  const j = (i: number) => ({ ciel: CIEL[d.daily.weather_code[i]] || 'variable', min: Math.round(d.daily.temperature_2m_min[i]), max: Math.round(d.daily.temperature_2m_max[i]), pluie_pourcent: d.daily.precipitation_probability_max[i] })
  return { lieu: p.nom, maintenant: { temperature: Math.round(d.current.temperature_2m), ciel: CIEL[d.current.weather_code] || 'variable', vent_kmh: Math.round(d.current.wind_speed_10m) }, aujourdhui: j(0), demain: j(1), apres_demain: j(2) }
}

// ---------- recherche web (OpenAI) ----------
function nettoyer(t: string) {
  return t.replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').replace(/\(\s*\[?[a-z0-9.-]+\.[a-z]{2,}[^)]*\)/gi, '').replace(/https?:\/\/\S+/g, '').replace(/[*#_`>]/g, '').replace(/\s+/g, ' ').replace(/\s+([.,!?;:])/g, '$1').trim()
}
async function chercher(question: string, enfant: boolean) {
  const key = env('OPENAI_API_KEY'); if (!key) throw new Http(500, 'clé OpenAI absente')
  const date = new Date().toLocaleDateString('fr-FR', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric', timeZone: 'Europe/Paris' })
  const consigne = `Nous sommes le ${date}. Tu cherches sur Internet pour Léo, un robot qui va RÉPONDRE À VOIX HAUTE à une famille française. Réponds en français, en 2 ou 3 phrases courtes et naturelles à dire à l'oral : l'essentiel d'abord, les chiffres utiles, et la date de l'info si elle compte. Jamais de liste, de lien, de source entre parenthèses ni de mise en forme. Si tu n'es pas sûr, dis-le simplement.` + (enfant ? ` La question vient d'un ENFANT : réponse simple, adaptée à un enfant, rien d'effrayant, violent ou pour adultes. Si la question porte sur une actualité violente ou qui fait peur (guerre, attentat, crime, catastrophe), sur la sexualité, la drogue ou la politique, ne cherche pas et réponds exactement : SUJET_PARENT.` : '')
  const corps = (model: string) => ({ model, instructions: consigne, input: question, tools: [{ type: 'web_search', search_context_size: 'low', user_location: { type: 'approximate', country: 'FR', city: 'Marseille', region: "Provence-Alpes-Côte d'Azur", timezone: 'Europe/Paris' } }], max_tool_calls: 1, max_output_tokens: 300 })
  let r = await fetch('https://api.openai.com/v1/responses', { method: 'POST', headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' }, body: JSON.stringify(corps(env('WEB_MODEL') || 'gpt-4.1-mini')) })
  if (r.status === 400 || r.status === 404) {   // modèle refusé avec l'outil : on essaie le suivant
    const c = corps('gpt-5-mini') as any; c.reasoning = { effort: 'minimal' }; delete c.max_output_tokens; c.max_output_tokens = 800
    r = await fetch('https://api.openai.com/v1/responses', { method: 'POST', headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' }, body: JSON.stringify(c) })
  }
  if (!r.ok) throw new Http(502, 'recherche impossible (' + r.status + ') ' + texte(await r.text(), 160))
  const d = await r.json()
  let t = ''
  for (const o of d.output || []) if (o.type === 'message') for (const c of o.content || []) if (c.type === 'output_text') t += c.text
  t = nettoyer(t)
  if (!t) throw new Http(502, 'rien trouvé')
  if (/SUJET_PARENT/.test(t)) return { sujet_parent: true }
  return { reponse: texte(t, 700) }
}

// ---------- v2 : QUIZ — 10 questions préparées d'un coup par un modèle fiable (Léo n'a plus qu'à les lire) ----------
const jourQuiz = new Map<string, { d: string; n: number }>()
function quotaQuiz(fam: string) {
  const max = Number(env('QUIZ_DAILY_MAX')) || 40, d = new Date().toISOString().slice(0, 10)
  const q = jourQuiz.get(fam); const c = q && q.d === d ? q : { d, n: 0 }
  if (c.n >= max) return false
  c.n++; jourQuiz.set(fam, c); return true
}
const SCHEMA = { type: 'object', additionalProperties: false, required: ['questions'], properties: { questions: { type: 'array', items: { type: 'object', additionalProperties: false, required: ['question', 'choix', 'bonne', 'explication'], properties: { question: { type: 'string' }, choix: { type: 'array', items: { type: 'string' } }, bonne: { type: 'integer' }, explication: { type: 'string' } } } } } }
const estQuestion = (c: string) => /\?\s*$/.test(c) || /^(quel|quelle|quels|quelles|qu['’]est|que |qui |comment|pourquoi|combien|où|est-ce)/i.test(c.trim())
function valide(x: any) {
  if (!x || typeof x.question !== 'string' || x.question.length < 8 || !Array.isArray(x.choix) || x.choix.length !== 3) return false
  const c = x.choix.map((y: unknown) => String(y || '').trim())
  if (c.some((y: string) => !y || y.length > 45 || y.split(/\s+/).length > 7 || estQuestion(y))) return false
  if (new Set(c.map((y: string) => y.toLowerCase())).size !== 3) return false
  return Number.isInteger(x.bonne) && x.bonne >= 0 && x.bonne <= 2
}
async function quiz(theme: string, age: number, deja: string[]) {
  const key = env('OPENAI_API_KEY'); if (!key) throw new Http(500, 'clé OpenAI absente')
  const niveau = age <= 6 ? `un enfant de ${age} ans qui ne sait pas encore bien lire : questions TRÈS simples, mots de tous les jours, réponses d'1 à 3 mots` : age <= 8 ? `un enfant de ${age} ans : questions simples et amusantes` : age <= 12 ? `un enfant de ${age} ans (CM/6e) : questions de niveau moyen, connues des enfants de cet âge` : age <= 16 ? `un ado de ${age} ans : questions plus difficiles` : `un adulte : questions variées, de facile à difficile`
  const consigne = `Tu écris un quiz en FRANÇAIS sur le thème « ${theme} » pour ${niveau}. Exactement 10 questions à choix multiple.
Règles STRICTES :
- Chaque question est une vraie question courte (15 mots max), SANS numéro, sans les choix dedans.
- "choix" = exactement 3 RÉPONSES courtes (1 à 4 mots), jamais des questions, sans lettre A/B/C, toutes plausibles et du même type (3 personnages, 3 nombres, 3 lieux…).
- UNE seule bonne réponse, et "bonne" = son index (0, 1 ou 2). Varie la position de la bonne réponse.
- Uniquement des faits CERTAINS, connus et qui ne changent pas avec le temps (pas de scores récents, pas de saisons, pas de mises à jour, pas de prix). Dans le doute, choisis une autre question.
- Pour un jeu vidéo, un dessin animé ou une série : seulement les éléments les plus célèbres et stables (personnages, objets, lieux connus de tous les joueurs ou fans).
- Rien d'effrayant, de violent ou pour adultes si c'est pour un enfant.
- "explication" : une phrase très courte qui dit la bonne réponse.
- Questions toutes différentes, de difficulté progressive.` + (deja.length ? `\nNe repose AUCUNE de ces questions déjà posées :\n- ${deja.join('\n- ')}` : '')
  const appel = async (model: string) => {
    const corps: any = { model, instructions: consigne, input: `Quiz « ${theme} », 10 questions.`, text: { format: { type: 'json_schema', name: 'quiz', strict: true, schema: SCHEMA } }, max_output_tokens: 2500 }
    if (/^gpt-5/.test(model)) { corps.reasoning = { effort: 'low' }; corps.max_output_tokens = 6000 }
    const r = await fetch('https://api.openai.com/v1/responses', { method: 'POST', headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' }, body: JSON.stringify(corps) })
    if (!r.ok) throw new Http(502, 'quiz impossible (' + r.status + ') ' + texte(await r.text(), 160))
    const d = await r.json()
    let t = ''
    for (const o of d.output || []) if (o.type === 'message') for (const c of o.content || []) if (c.type === 'output_text') t += c.text
    return (JSON.parse(t || '{}').questions || []) as any[]
  }
  let qs: any[] = []
  try { qs = await appel(env('QUIZ_MODEL') || 'gpt-4.1') } catch (e) { qs = await appel('gpt-4.1-mini') }
  let ok = qs.filter(valide)
  if (ok.length < 6) { const plus = (await appel(env('QUIZ_MODEL') || 'gpt-4.1')).filter(valide); ok = ok.concat(plus) }
  if (ok.length < 3) throw new Http(502, 'quiz raté, réessaie')
  // les 3 choix sont mélangés ici : la bonne réponse n'est jamais toujours au même endroit
  return ok.slice(0, 10).map((x) => {
    const c = x.choix.map((y: unknown) => texte(y, 45)), bon = c[x.bonne]
    for (let i = c.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [c[i], c[j]] = [c[j], c[i]] }
    return { question: texte(x.question, 160).replace(/^\s*(question\s*\d+\s*[:.\-–]?\s*)/i, ''), choix: c, bonne: c.indexOf(bon), explication: texte(x.explication, 160) }
  })
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders })
  try {
    if (req.method !== 'POST') return json({ error: 'Méthode non autorisée' }, 405)
    const brut = await req.text()
    if (brut.length > 4000) return json({ error: 'requête trop lourde' }, 413)
    const b = JSON.parse(brut || '{}')
    const F = await famille(b)
    if (b.action === 'meteo') return json({ ok: true, ...(await meteo(texte(b.lieu, 60))) })
    if (b.action === 'chercher') {
      const q = texte(b.question, 300); if (q.length < 3) throw new Http(400, 'quelle est la question ?')
      if (!quota(F)) throw new Http(429, 'Léo a déjà fait toutes ses recherches Internet pour aujourd’hui')
      return json({ ok: true, ...(await chercher(q, b.enfant !== false)) })
    }
    if (b.action === 'quiz') {   // v2
      const th = texte(b.theme, 60) || 'culture générale', age = Math.max(3, Math.min(99, Number(b.age) || 9))
      const deja = (Array.isArray(b.deja) ? b.deja : []).slice(-25).map((x: unknown) => texte(x, 90)).filter(Boolean)
      if (!quotaQuiz(F)) throw new Http(429, 'Léo a déjà fait beaucoup de quiz aujourd’hui')
      return json({ ok: true, theme: th, questions: await quiz(th, age, deja) })
    }
    throw new Http(400, 'action inconnue')
  } catch (e) {
    const st = e instanceof Http ? e.status : 500
    return json({ error: e instanceof Error ? e.message : String(e) }, st)
  }
})
