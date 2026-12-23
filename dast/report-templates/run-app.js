// DAST per-run report — React (via htm, no build). Consumes window.__RUN__.
const html = htm.bind(React.createElement);
const { useState } = React;
const D = window.__RUN__ || {};

// Inline Lucide icon geometry; standalone templates include the vendor license notices.

const IC = {
  shield:'<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
  download:'<path d="M12 15V3"/><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/>',
  ext:'<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
  arrow:'<path d="M5 12h14"/><path d="m12 5 7 7-7 7"/>',
  chevd:'<path d="m6 9 6 6 6-6"/>', chevr:'<path d="m9 18 6-6-6-6"/>',
  bot:'<path d="M12 8V4H8"/><rect width="16" height="12" x="4" y="8" rx="2"/><path d="M2 14h2"/><path d="M20 14h2"/><path d="M15 13v2"/><path d="M9 13v2"/>',
  sparkles:'<path d="M11.017 2.814a1 1 0 0 1 1.966 0l1.051 5.558a2 2 0 0 0 1.594 1.594l5.558 1.051a1 1 0 0 1 0 1.966l-5.558 1.051a2 2 0 0 0-1.594 1.594l-1.051 5.558a1 1 0 0 1-1.966 0l-1.051-5.558a2 2 0 0 0-1.594-1.594l-5.558-1.051a1 1 0 0 1 0-1.966l5.558-1.051a2 2 0 0 0 1.594-1.594z"/><path d="M20 2v4"/><path d="M22 4h-4"/><circle cx="4" cy="20" r="2"/>',
  compass:'<circle cx="12" cy="12" r="10"/><path d="m16.24 7.76-1.804 5.411a2 2 0 0 1-1.265 1.265L7.76 16.24l1.804-5.411a2 2 0 0 1 1.265-1.265z"/>',
  warn:'<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
  ban:'<circle cx="12" cy="12" r="10"/><path d="M4.929 4.929 19.07 19.071"/>',
  check:'<path d="M20 6 9 17l-5-5"/>', x:'<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
  commit:'<circle cx="12" cy="12" r="3"/><line x1="3" x2="9" y1="12" y2="12"/><line x1="15" x2="21" y1="12" y2="12"/>'
};
const Icon = ({n, s=14}) => html`<svg className=ic width=${s} height=${s} viewBox="0 0 24 24" fill=none stroke=currentColor strokeWidth=2 strokeLinecap=round strokeLinejoin=round aria-hidden=true dangerouslySetInnerHTML=${{__html: IC[n]||""}}></svg>`;
const ORDER = ["vuln","UNVERIFIED","safe","not-tested","inconclusive"];
const LABEL = {vuln:"Vulnerabilities", "UNVERIFIED":"Unverified", safe:"Safe", "not-tested":"Not tested", inconclusive:"Inconclusive"};
const rank = s => { const i = ORDER.indexOf(s); return i<0?99:i; };

// deep-link from a decision step into the Command log: switch to the log tab + scroll/highlight the seq row.
let _setTab = null;
function goSeq(seq){
  if (_setTab) _setTab("log");
  if (seq == null) return;
  setTimeout(()=>{ const el=document.getElementById("seq-"+seq);
    if(el){ el.scrollIntoView({behavior:"smooth",block:"center"}); el.style.transition="background .4s";
      el.style.background="#fff3cd"; setTimeout(()=>{el.style.background="";},2000); } }, 220);
}

function Pill({s, children}) { return html`<span className=${"pill b-"+s}>${children||s}</span>`; }

// inline code highlighter for prose (paths, files, settings.X, ClassNames, headers, HTTP, hashes)
function hl(s){
  s = (s||"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
  return s.replace(/(\/[A-Za-z][\w./{}:-]+|\b[\w-]+\.(?:py|js|ts|tsx|xml|json|html|cmake|conf|ini|yaml)\b|\bsettings\.\w+|\b[A-Z][a-zA-Z0-9]+(?:Service|View|Handler|Authorizer|Serializer|Error|Middleware)\b|Access-Control-[A-Za-z-]+|HTTP\/\d(?:\.\d)?|\b[0-9a-f]{10,40}\b)/g, '<code>$1<\/code>');
}
const Prose = ({t}) => html`<span dangerouslySetInnerHTML=${{__html: hl(t)}}></span>`;
// split prose into sentence bullets (guards decimals/IPs/versions so 25.5.0 doesn't split)
function bullets(t){
  if(!t) return [];
  const p = String(t).split(/(?<=[a-z\)\]"'%])\.\s+(?=[A-Z(])/).map(x=>x.trim()).filter(Boolean);
  return p.length>1 ? p : [t];
}
const Reasoning = ({t}) => {
  const bs = bullets(t);
  return bs.length>1
    ? html`<ul className=rlist>${bs.map((b,i)=>html`<li key=${i} dangerouslySetInnerHTML=${{__html: hl(b + (/[.!?]$/.test(b)?'':'.'))}}></li>`)}</ul>`
    : html`<div className=prose dangerouslySetInnerHTML=${{__html: hl(t)}}></div>`;
};

function Step({s, n}) {
  const [open, setOpen] = useState(false);
  return html`<div className=step>
    <div className=shead onClick=${()=>setOpen(!open)}>
      <${Icon} n=${open?"chevd":"chevr"} s=13/>
      <span className=seq>${n!=null?n:"seq "+s.seq}</span>
      <span style=${{flex:1,fontWeight:600}}>${s.label||"probe"}</span>
      <span className=muted style=${{fontSize:"11.5px"}}>seq ${s.seq} · ${s.failed?"failed, ":""}exit ${s.exit} · ${s.bytes}b${s.agent_label?html` · <${Icon} n=bot s=13/> <b style=${{color:"var(--blue)"}}>${s.agent_label}</b>`:""}</span>
    </div>
    ${open && html`<div>
      <div className=cmd>${s.clean||s.command}</div>
      <div className=muted style=${{margin:"0 .6rem", fontSize:"11px"}}>response (${s.evidence_file||"captured"}):</div>
      <div className=resp>${s.response || "(no captured body)"}</div>
    </div>`}
  </div>`;
}

const SCOL = {vuln:"var(--vuln)", UNVERIFIED:"var(--unv)", safe:"var(--safe)", "not-tested":"var(--nt)", inconclusive:"var(--inc)"};
const STATUS_WORDS = {"":1, vuln:1, safe:1, inconclusive:1, unverified:1, "not-tested":1};
const isRealSeq = s => s!=null && /^\d+$/.test(String(s));
// A conclusion that is just the bare status word ("→ vuln") carries no information — suppress it.
const degenerate = c => STATUS_WORDS[(c||"").trim().toLowerCase()] === 1;
// Provenance: was this trace hand-authored (real reasoning) or auto-derived by backfill?
function Provenance({d}) {
  if (d.origin === "synthesized")
    return html`<span className="chip auto" title="auto-derived from the recording agent's probes — no hand-authored reasoning">auto-derived</span>`;
  if (d.origin === "authored")
    return html`<span className="chip authored" title="hand-authored by the recording agent at verdict time">authored</span>`;
  return "";
}
// The vocabulary arrives with the payload rather than being spelled here, so this page cannot label a
// value the engine never publishes. Which two answers carry a signal IS this page's own — it decides how
// they are drawn, not what they mean — so it is spelled once for every place that draws one.
const PRODSIGNAL = {"prod-vulnerable":{chip:"pv",col:"var(--vuln)"},"prod-safe":{chip:"ps",col:"var(--safe)"}};
const prodChip = p => (PRODSIGNAL[p]||{}).chip || "pn";
const prodColour = p => (PRODSIGNAL[p]||{}).col || "var(--nt)";
const prodAnswers = () => [...(D.prod_statuses||[]), "pending"];
function ProdBadge({d}) {
  const p = (d.prod_status||"").trim(); if(!p) return "";
  const known = (D.prod_statuses||[]).indexOf(p) !== -1;
  return html`<span className=${"chip prod "+prodChip(p)}
    title=${known?"cross-environment prod verdict":"outside the production vocabulary — this states no production verdict"}
    >${known?p.toUpperCase():"«"+p+"»"}</span>`;
}
// SARIF threadFlow: the decisive, ordered seq→why chain (deep-links into the Command log). Each step
// carries the inference (why) + the decisive observation. Falls back to reasoning + links when no
// trace was captured — never the raw command dump.
function ThreadFlow({v}) {
  const d = v.decision;
  if (d && (d.flow||[]).length) return html`<div className=kv>
    <b>How it was decided</b> <${Provenance} d=${d}/>
    <ol className=tflow>${d.flow.map((s,i)=>html`<li key=${i}>
      ${isRealSeq(s.seq)
        ? html`<a className=seqref href=${"#seq-"+s.seq} onClick=${e=>{e.preventDefault();goSeq(s.seq);}}>#${s.seq}</a>`
        : html`<span className="seqref none" title="source-review / no single activity seq">#${s.seq||"—"}</span>`}
      <span className=why>${s.why}</span>
      ${s.observed?html`<span className=observed>${s.observed}</span>`:""}</li>`)}</ol>
    ${(d.conclusion && !degenerate(d.conclusion))?html`<p className=concl><b>→ ${d.conclusion}</b></p>`:""}
    ${d.ruled_out?html`<div className=ruled><b>Why not a false positive:</b> ${d.ruled_out}</div>`:""}</div>`;
  return html`<div className=kv><b>Reasoning</b><${Reasoning} t=${v.reasoning}/>
    <p className=sub style=${{marginTop:".3rem"}}>${v.report_href?html`Proof & copy-paste steps → <a className=rowact href=${v.report_href}>open finding report <${Icon} n=arrow s=12/></a> · `:""}<a href="#" onClick=${e=>{e.preventDefault();goSeq(null);}}>every command → Command log</a></p></div>`;
}
function DecisionCard({v}) {
  const nt = v.status==="not-tested";
  const [open,setOpen] = useState(v.status==="vuln"||v.status==="UNVERIFIED"||nt);
  const col = SCOL[v.status]||"#777";
  const d = v.decision||{};
  return html`<div className=vcard style=${{borderLeftColor:col}}>
    <div className=vhead onClick=${()=>setOpen(!open)}>
      <${Icon} n=${open?"chevd":"chevr"} s=14/><${Pill} s=${v.status}/>
      <${ProdBadge} d=${d}/>
      <span className=t>${v.item}</span>
      <span className=muted style=${{fontSize:"12px"}}>${v.target}${v.agent_label?html` · <${Icon} n=bot s=13/> ${v.agent_label}`:""}</span>
      ${v.report_href && html`<a className=rowact href=${v.report_href} onClick=${e=>e.stopPropagation()} style=${{fontSize:"12px",fontWeight:700}}>report <${Icon} n=arrow s=12/></a>`}
      ${v.report_href && html`<a className=rowact href=${v.report_href} download onClick=${e=>e.stopPropagation()} title="Download this report" style=${{fontSize:"12px"}}><${Icon} n=download s=13/></a>`}
    </div>
    ${open && html`<div className=vbody>
      ${nt
        ? html`<div className=note style=${{borderLeftColor:"var(--nt)"}}><b><${Icon} n=ban s=14/> Precondition not met — not tested.</b><div style=${{marginTop:".3rem"}}><${Reasoning} t=${v.reasoning}/></div></div>`
        : html`<div>
            ${v.hypothesis && html`<div className=kv><b>Tested</b><div className=prose><${Prose} t=${v.hypothesis}/></div></div>`}
            ${d.summary && html`<div className=kv><b>Decision</b><div className=prose><b style=${{color:col}}>${(v.status||"").toUpperCase()}</b> — ${d.summary}</div></div>`}
            <${ThreadFlow} v=${v}/>
            ${(d.flow&&d.flow.length&&v.reasoning) ? html`<details style=${{marginTop:".4rem"}}><summary className=sub>full reasoning</summary><div style=${{marginTop:".3rem"}}><${Reasoning} t=${v.reasoning}/></div></details>` : ""}
          </div>`}
    </div>`}
  </div>`;
}
// "Findings & Checks" = SARIF results: coverage summary + every check as a DecisionCard (merges old Overview/Coverage/Verdicts).
function FindingsChecks() {
  const [q, setQ] = useState("");
  const all = D.verdicts || [];
  const present = ORDER.filter(s => all.some(v=>v.status===s));
  const [active, setActive] = useState(present);
  const toggle = s => setActive(active.includes(s) ? active.filter(x=>x!==s) : [...active, s]);
  const ql = q.toLowerCase();
  const rows = all.filter(v => active.includes(v.status) && (!ql || (v.item+v.reasoning+v.hypothesis).toLowerCase().includes(ql)))
                  .slice().sort((a,b)=>rank(a.status)-rank(b.status));
  const x = D.exploration, pv = D.prod_validation;
  const metric=(label,val,c)=>html`<div><div className=muted>${label}</div><b style=${{fontSize:"1.15rem",color:c||"inherit"}}>${val}</b></div>`;
  return html`<div>
    ${x ? html`<div className=m style=${{marginBottom:".8rem"}}><div style=${{display:"flex",gap:"1.8rem",flexWrap:"wrap",alignItems:"center"}}>
      ${metric("floor", x.floor.planned ? `${x.floor.done}/${x.floor.total}` : "unplanned", !x.floor.planned || x.floor.done<x.floor.total?"var(--vuln)":"var(--safe)")}
      ${metric("explore", `${x.explore.done}/${x.explore.total}`, "")}
      ${metric("novel approaches", `${x.novel}`, x.novel?"var(--safe)":"")}
      ${metric("CVE sweep", x.cve_swept?"yes":"NO", x.cve_swept?"var(--safe)":"var(--vuln)")}
      ${pv ? metric("prod", `${(pv.counts||{})["prod-vulnerable"]||0} vuln · ${(pv.counts||{})["prod-safe"]||0} safe`, "") : ""}
    </div></div>` : ""}
    <div className=controls>
      ${present.map(s=>html`<span key=${s} className=${"fbtn"+(active.includes(s)?" on":"")}
        style=${active.includes(s)?{background:SCOL[s],borderColor:SCOL[s]}:{}} onClick=${()=>toggle(s)}>
        ${LABEL[s]} ${all.filter(v=>v.status===s).length}</span>`)}
      <input placeholder="search checks…" value=${q} onInput=${e=>setQ(e.target.value)}/>
    </div>
    ${ORDER.filter(s=>active.includes(s)).map(s=>{
      const grp = rows.filter(v=>v.status===s); if(!grp.length) return null;
      return html`<div key=${s}>
        <h3 style=${{borderBottom:"2px solid "+SCOL[s], paddingBottom:".2rem"}}><${Pill} s=${s}/> ${LABEL[s]} <span className=muted>(${grp.length})</span></h3>
        ${grp.map((v,i)=>html`<${DecisionCard} key=${i} v=${v}/>`)}
      </div>`;
    })}
    ${!rows.length && html`<p className=muted>No checks match.</p>`}
  </div>`;
}

function Changed() {
  const c = D.changed || {};
  if (!c.has_prev) return html`<p className=note>No previous run <b>for this target</b> to diff against — this run is the baseline. Source-drift and endpoint diffs will appear once a second run of the same target exists.</p>`;
  const sh = c.source_heads||[], ea=c.endpoints_added||[], er=c.endpoints_removed||[], mi=c.mitigations||[];
  const hasChange = c.sources_changed || ea.length || er.length || mi.length;
  const an = c.analysis || {};
  const riskcol = {high:"var(--vuln)", medium:"var(--inc)", low:"var(--safe)"};
  return html`<div>
    <p className=sub>Diff vs <b>${c.prev_run}</b>.</p>
    ${(an.summary || (an.security_relevant||[]).length || (an.prioritized_checks||[]).length) ? html`<div className=note style=${{borderLeftColor:"var(--blue)",background:"#eef4ff"}}>
      <b><${Icon} n=sparkles s=15/> AI change analysis</b>
      ${an.summary && html`<p style=${{margin:".3rem 0"}}>${an.summary}</p>`}
      ${(an.security_relevant||[]).length>0 && html`<table className=t><tr><th>Area</th><th>Change</th><th>Risk</th><th>Why it matters</th></tr>
        ${an.security_relevant.map((r,i)=>html`<tr key=${i}><td><code>${r.area}</code></td><td>${r.change}</td>
          <td style=${{fontWeight:700,color:riskcol[r.risk]||"#333"}}>${r.risk}</td><td>${r.why}</td></tr>`)}</table>`}
      ${(an.prioritized_checks||[]).length>0 && html`<div style=${{marginTop:".4rem"}}><b>Prioritized checks driven by this diff (run on top of the floor):</b>
        <ul>${an.prioritized_checks.map((p,i)=>html`<li key=${i}><code>${p.skill}</code> on <b>${p.target}</b> — ${p.scope} <span className=sub>(${p.rationale})</span></li>`)}</ul></div>`}
    </div>` : (hasChange ? html`<p className=sub>Source/endpoints changed — run the change-analyst (Phase 4) to classify the risk and prioritize checks.</p>` : "")}
    ${!hasChange && html`<div className=note><b>No changes detected since the previous run — here's exactly why:</b>
      <ul style=${{margin:".3rem 0 0"}}>${(c.notes||[]).map((n,i)=>html`<li key=${i}>${n}</li>`)}</ul></div>`}
    ${sh.length>0 && html`<h3>Source code ${c.sources_changed?"— CHANGED":"— unchanged"}</h3><table className=t><tr><th>Repo</th><th>Previous</th><th>This run</th></tr>
      ${sh.map((x,i)=>html`<tr key=${i}><td>${x.repo}</td><td>${x.prev||"—"}</td>
        <td className=${x.changed?"chg":""}>${x.cur||"—"}${x.changed?" ⟵ changed":""}</td></tr>`)}</table>`}
    ${(c.git_changes||[]).map((g,i)=>html`<div key=${i} style=${{marginTop:".6rem"}}>
      <h4 style=${{margin:".4rem 0"}}><${Icon} n=commit s=14/> ${g.repo} <code>${g.prev}…${g.cur}</code> — ${g.commits.length} commit${g.commits.length===1?"":"s"}
        ${g.affected_targets.length?html` <span className=chg>· affects ${g.affected_targets.join(", ")}</span>`:""}</h4>
      <ul style=${{margin:".2rem 0"}}>${g.commits.slice(0,25).map((cm,j)=>html`<li key=${j}><code>${cm}</code></li>`)}</ul>
      ${g.files.length>0 && html`<details><summary className=sub>${g.files.length} changed file(s) in scope</summary>
        <pre style=${{maxHeight:"260px",overflow:"auto"}}>${g.files.join("\n")}</pre></details>`}
    </div>`)}
    <h3>Endpoints ${c.endpoints_captured?"":"— not captured"}</h3>
    ${!c.endpoints_captured
      ? html`<p className=note><${Icon} n=warn s=14/> No endpoint inventory was captured for this run, so endpoint-level drift can't be shown. Check the target's configured schema sources and snapshot diagnostics.</p>`
      : (ea.length||er.length)
        ? html`${er.map((e,i)=>html`<div key=${"r"+i}><span className=rem>− removed</span> <code>${e}</code></div>`)}
                ${ea.map((e,i)=>html`<div key=${"a"+i}><span className=add>+ added</span> <code>${e}</code></div>`)}`
        : html`<p className=sub>No endpoints added or removed.</p>`}
    ${mi.length>0 && html`<h3>Mitigations / security headers</h3>${mi.map((m,i)=>html`<div key=${i} className=chg>~ ${m}</div>`)}`}
  </div>`;
}

function Regression() {
  const r = D.regression || [];
  if (!r.length) return html`<p className=note>No prior findings tracked for regression on this run.</p>`;
  const col = {fixed:"var(--safe)", open:"var(--vuln)", regressed:"var(--unv)", inconclusive:"var(--inc)"};
  return html`<table className=t><tr><th>Finding</th><th>Status this run</th></tr>
    ${r.map((x,i)=>html`<tr key=${i}><td>${x.finding}</td>
      <td style=${{fontWeight:700, color:col[x.status]||"#333"}}>${x.status}</td></tr>`)}</table>`;
}

function Coverage() {
  const all = (D.verdicts||[]).slice().sort((a,b)=>rank(a.status)-rank(b.status));
  const done = all.filter(v=>v.status!=="not-tested").length;
  const nt = all.filter(v=>v.status==="not-tested").length;
  const x = D.exploration;
  const metric = (label,val,col) => html`<div><div className=muted>${label}</div><b style=${{fontSize:"1.25rem",color:col||"inherit"}}>${val}</b></div>`;
  const floorOnly = x && x.explore.done===0 && x.novel===0;
  return html`<div>
    ${x ? html`<div className=m style=${{marginBottom:"1rem"}}>
      <h3 style=${{marginTop:0}}><${Icon} n=compass s=17/> Exploration <span className=sub>— the floor is the floor of shame, not the goal</span></h3>
      <div style=${{display:"flex",gap:"2rem",flexWrap:"wrap"}}>
        ${metric("floor (audited)", x.floor.planned ? `${x.floor.done}/${x.floor.total}` : "unplanned — the run never built its plan", !x.floor.planned || x.floor.done<x.floor.total?"var(--vuln)":"var(--safe)")}
        ${metric("explore menu", `${x.explore.done}/${x.explore.total}`, x.explore.done?"var(--safe)":"var(--vuln)")}
        ${metric("novel chains", x.novel, x.novel?"var(--safe)":"var(--nt)")}
        ${metric("CVE sweep", x.cve_swept?"yes":"NO", x.cve_swept?"var(--safe)":"var(--vuln)")}
      </div>
      ${floorOnly ? html`<p style=${{color:"var(--vuln)",fontWeight:600,margin:".6rem 0 0"}}><${Icon} n=warn s=14/> This run stayed at the floor — the explore menu, CVE sweep and novel chains were untouched. Drive breadth next run.</p>`:""}
      ${(x.explore.untouched||[]).length ? html`<p className=sub style=${{marginTop:".5rem"}}>Explore menu not yet worked (${x.explore.untouched.length}): ${x.explore.untouched.map((s,i)=>html`<span key=${i} className=pill style=${{marginRight:"3px"}}>${s}</span>`)}</p>`:""}
    </div>`:""}
    <p><b>${done}</b> of <b>${all.length}</b> checks completed${nt?html` · <b style=${{color:"var(--nt)"}}>${nt} not tested</b>`:""}. Full coverage map — every check, its verdict, and (if skipped) why:</p>
    <table className=t><tr><th>Check</th><th>Target</th><th>Verdict</th><th>Why (if not tested)</th></tr>
      ${all.map((v,i)=>html`<tr key=${i}><td>${v.item}</td><td className=sub>${v.target}</td>
        <td><${Pill} s=${v.status}/></td><td className=sub>${v.status==="not-tested"?v.reasoning:""}</td></tr>`)}
    </table>
  </div>`;
}

// Command log = SARIF "all locations": the complete chronological audit trail. Agent is a FILTER, not a grouping.
function CommandLog() {
  const a = D.activities || [];
  const [q,setQ] = useState("");
  const [ag,setAg] = useState("all");
  const agents = ["all", ...Array.from(new Set(a.map(x=>x.agent_label||"(unattributed)")))];
  const ql=q.toLowerCase();
  const rows = a.filter(x=>(ag==="all"||(x.agent_label||"(unattributed)")===ag) && (!ql || (x.command||"").toLowerCase().includes(ql)));
  return html`<div>
    <p className=sub>${a.length} commands logged, in order — the complete audit trail. Decisive ones are linked from each check's decision (Findings & Checks). Click a row for its command + response.</p>
    <div className=controls>
      <select value=${ag} onChange=${e=>setAg(e.target.value)}>${agents.map(g=>html`<option key=${g} value=${g}>${g==="all"?("all agents ("+a.length+")"):g}</option>`)}</select>
      <input placeholder="search ${a.length} commands…" value=${q} onInput=${e=>setQ(e.target.value)}/>
    </div>
    ${rows.map(s=>html`<div key=${s.seq} id=${"seq-"+s.seq}><${Step} s=${s}/></div>`)}
    ${!rows.length && html`<p className=muted>No commands match.</p>`}
  </div>`;
}

function Target() {
  const t = D.target_ctx || {};
  if (!t.name) return html`<p className=note>No target context captured for this run. (Run <code>snapshot --target ${"<name>"}</code> to record environment, AWS deployed build, and source commits.)</p>`;
  const e = t.environment || {}, aws = t.aws || {}, sp = t.source_pin || {};
  const kv = (label, val) => val ? html`<div style=${{display:"flex",gap:".5rem"}}><span className=muted style=${{minWidth:"110px"}}>${label}</span><b>${val}</b></div>` : "";
  return html`<div>
    <p><b>${t.name}</b> <span className=muted>· ${t.component_type}</span><br/><span className=sub>${t.description}</span></p>
    <div style=${{display:"grid",gridTemplateColumns:"1fr 1fr",gap:"1rem"}}>
      <div className=m><h3 style=${{marginTop:0}}>Environment</h3>
        ${kv("tier", e.tier)}${kv("stand", e.stand)}${kv("host", e.host)}${kv("connection", D.connection)}${kv("rules", e.rules)}
      </div>
      <div className=m><h3 style=${{marginTop:0}}>Deployed build (AWS)</h3>
        ${Object.keys(aws).length ? html`
          ${aws.version?html`<div style=${{display:"flex",gap:".5rem"}}><span className=muted style=${{minWidth:"110px"}}>version</span><b style=${{fontSize:"1.05rem",color:"var(--accent)"}}>${aws.version}</b></div>`:""}
          ${kv("account", aws.account)}${kv("region", aws.region)}${kv("cluster", aws.cluster)}
          ${kv("image", aws.image_repo)}${kv("tag", aws.image_tag)}${kv("pushed", aws.pushed_at)}
          ${(aws.images||[]).length ? html`<details style=${{marginTop:".5rem"}}><summary className=sub>${aws.images.length} deployed image(s) on this stand</summary>
            <table className=t><tr><th>service</th><th>image:tag</th></tr>
              ${aws.images.map((im,i)=>html`<tr key=${i}><td>${im.service}</td><td><code>${im.image}</code></td></tr>`)}</table></details>` : ""}
        ` : html`<span className=sub>AWS context not captured (profile/credentials unavailable at snapshot).</span>`}
      </div>
    </div>
    <h3>Sources @ analysis</h3>
    <table className=t><tr><th>Repo</th><th>Branch</th><th>Commit</th><th>Path / role</th></tr>
      ${(t.sources||[]).map((s,i)=>html`<tr key=${i}><td>${s.repo}</td><td>${s.branch||"—"}</td>
        <td><code>${s.commit||"—"}</code></td><td>${s.path} <span className=sub>${s.role}</span></td></tr>`)}
      ${sp.commit && html`<tr><td>${sp.repo} <span className=sub>(source_pin)</span></td><td>—</td><td><code>${sp.commit}</code></td><td className=sub>${sp.resolved_from}</td></tr>`}
    </table>
    ${(aws.version && !sp.commit) ? html`<p className=sub style=${{marginTop:".3rem"}}><${Icon} n=warn s=13/> The <b>deployed build</b> (image tag <code>${aws.version}</code>) and the <b>analyzed source</b> commit above are independent identifiers — the locally-pulled source may be ahead of what's deployed on this stand. Targets with a <code>source_pin</code> map a deployed build to an exact commit.</p>` : ""}
    ${(t.depends_on||[]).length>0 && html`<h3>Dependencies</h3>
      ${t.depends_on.map((d,i)=>html`<span key=${i} className="pill ${d.optional?'b-not-tested':'b-vuln'}" style=${{marginRight:".4rem"}}>${d.target} ${d.optional?'· optional':'· hard'}</span>`)}`}
  </div>`;
}

function Overview() {
  const s = D.status||{}, f=s.findings||[];
  return html`<div>
    ${f.length>0 ? html`<h3>Findings <span className=sub>(click to open the report)</span></h3>${f.map((x,i)=>html`
        <div key=${i} className=vcard style=${{display:"flex",gap:".5rem",alignItems:"center",padding:".55rem .85rem",borderLeftColor:"var(--vuln)"}}>
          <a href=${x.href||"#"} style=${{display:"flex",gap:".5rem",alignItems:"center",flex:1,textDecoration:"none",color:"inherit"}}>
            ${x.severity && html`<span className=${"pill sev-"+x.severity}>${x.severity}</span>`}
            <b style=${{flex:1}}>${x.title}</b>
            <span className="muted rowact" style=${{fontSize:"12px"}}>${x.status} · open <${Icon} n=arrow s=12/></span></a>
          ${x.href && html`<a className=rowact href=${x.href} download title="Download this report" style=${{fontSize:"12px"}}><${Icon} n=download s=13/></a>`}
        </div>`)}`
      : html`<p className=note>No confirmed findings on this run.</p>`}
    ${(D.prod_validation && D.prod_validation.findings) ? html`<h3>Prod cross-validation <span className=sub>— is prod affected?</span></h3>
      <p className=sub>Each confirmed test finding re-tested on prod: ${prodAnswers()
          .filter(a => (D.prod_validation.counts||{})[a] || PRODSIGNAL[a])
          .map((a,i) => html`${i?" · ":""}<b key=${a} style=${{color:prodColour(a)}}>${(D.prod_validation.counts||{})[a]||0} ${a==="pending"?"pending validation":a}</b>`)}</p>
      <table className=t><tr><th>Confirmed finding</th><th>Prod status</th></tr>
        ${D.prod_validation.items.map((x,i)=>{const col=prodColour(x.prod);
          return html`<tr key=${i}><td>${x.finding}</td><td style=${{color:col,fontWeight:600}}>${x.prod}${x.reason ? html`<div className=sub style=${{fontWeight:400}}>${x.reason}</div>` : ""}</td></tr>`})}</table>`:""}
    <h3>Artifacts</h3>
    <p className=sub><a href="activity.jsonl">raw activity.jsonl</a> (captured responses are inline per step above) · <a href=${D.hub_href||"../../index.html"}>← reports hub</a></p>
  </div>`;
}

function App() {
  const s = D.status||{}, cov=s.coverage||{}, integ=s.integrity||{};
  const counts = s.counts||{};
  const tabs = [["target","Target"],["findings","Findings & Checks"],["changed","What changed"],["regression","Regression"],["log","Command log"]];
  const tcount = {findings:(D.verdicts||[]).length, log:(D.activities||[]).length, changed:(D.changed&&D.changed.has_prev)?"Δ":""};
  const [tab,setTab] = useState("findings");
  _setTab = setTab;
  const Body = {target:Target, findings:FindingsChecks, changed:Changed, regression:Regression, log:CommandLog}[tab];
  const nFind = (counts.vuln||0);
  const nDistinct = s.distinct_findings;
  return html`<div className=wrap>
    <div className=toprow>
      <h1 style=${{display:"flex",alignItems:"center",gap:".5rem"}}><${Icon} n=shield s=24/> DAST · ${D.run_id}</h1>
      <div style=${{display:"flex",alignItems:"center",gap:".8rem"}}>
        <div className=sub>${D.type||""} · stand ${D.stand||""} · ${D.connection||""} · ${D.date||""}</div>
        <a href=${D.run_id+".zip"} download className="iconbtn pri"
           title="Download this whole run as a self-contained zip — report + findings + evidence, with an index.html to navigate offline"><${Icon} n=download s=14/> download run</a>
      </div>
    </div>
    <div className=banner>
      <div className=stat title="Per-check verdicts marked 'vuln' on this run (before de-duplication). Multiple facet-verdicts of the same bug collapse into one distinct finding on the triage board."><span className=n style=${{color:nFind?"var(--vuln)":"var(--safe)"}}>${nFind||"0"}</span><span className=l>vuln verdict${nFind===1?"":"s"}${(nDistinct!=null&&nFind)?html` → <a href=${(D.hub_href||"../../index.html").replace("index.html","triage.html")+"#run="+encodeURIComponent(D.run_id)} title="open these on the triage board">${nDistinct} distinct finding${nDistinct===1?"":"s"}</a>`:""}</span></div>
      <div className=stat><span className=n>${cov.done||0}/${cov.total||0}</span><span className=l>checks completed${cov.not_tested?(" · "+cov.not_tested+" not tested"):""}</span></div>
      <div className=stat title="The activity log reconciles with the verdicts — every verdict is backed by logged commands and no evidence was lost (audit passed)."><span className=n style=${{color:integ.pass?"var(--safe)":"var(--vuln)"}}><${Icon} n=${integ.pass?"check":"x"} s=22/></span><span className=l>evidence integrity</span></div>
      <div style=${{flex:1}}></div>
      <div className=sub>${Object.keys(counts).sort((a,b)=>rank(a)-rank(b)).map(k=>html`<${Pill} key=${k} s=${k}>${k}: ${counts[k]}<//> `)}</div>
    </div>
    ${cov.not_tested>0 && html`<div className=note><${Icon} n=warn s=14/> Coverage is incomplete — ${cov.not_tested} check(s) were not tested (precondition unmet). This run is <b>not</b> a clean bill of health; see the Coverage tab.</div>`}
    <div className=tabs>
      ${tabs.map(([k,l])=>html`<div key=${k} className=${"tab"+(tab===k?" on":"")} onClick=${()=>setTab(k)}>
        ${l}${tcount[k]!==""&&tcount[k]!==undefined?html`<span className=c>${tcount[k]}</span>`:""}</div>`)}
    </div>
    <div className=panel><${Body}/></div>
  </div>`;
}
ReactDOM.createRoot(document.getElementById("root")).render(html`<${App}/>`);

// Honor a deep-link arriving from the triage white-box / runs view: #seq-N opens the Command log and
// scrolls to that command; a bare tab key (#log/#findings/#target/#changed/#regression) opens that tab.
(function(){
  const h = (location.hash || "").replace("#","");
  const m = h.match(/^seq-(\d+)$/);
  if (m) { setTimeout(()=>goSeq(+m[1]), 300); return; }
  if (["target","findings","changed","regression","log"].includes(h))
    setTimeout(()=>{ if(_setTab) _setTab(h); }, 300);
})();
