// DAST hub / dashboard — React (htm, no build). Consumes window.__HUB__.
const html = htm.bind(React.createElement);
const { useState } = React;
const H = window.__HUB__ || {};
const sevcol = s => "sev-"+(s||"");

// Inline Lucide icon geometry; standalone templates include the vendor license notices.

const IC = {
  shield:'<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
  arrow:'<path d="M5 12h14"/><path d="m12 5 7 7-7 7"/>',
  download:'<path d="M12 15V3"/><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/>',
  ext:'<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>'
};
const Icon = ({n, s=14}) => html`<svg className=ic width=${s} height=${s} viewBox="0 0 24 24" fill=none stroke=currentColor strokeWidth=2 strokeLinecap=round strokeLinejoin=round aria-hidden=true dangerouslySetInnerHTML=${{__html: IC[n]||""}}></svg>`;

// The run archive is built alongside the run bundle (dast-engine `report <run_id>`) at a fixed
// name in the same directory as the run's index.html — derive its href rather than plumb a
// new data field through the run/hub payloads.
const archiveHref = href => href.replace(/index\.html$/, href.split("/").slice(-2, -1)[0] + ".zip");

function Runs() {
  const runs = H.runs || [];
  return html`<table className=t><thead><tr><th>Run</th><th>Date</th><th>Stand</th><th>Type</th><th>Result</th><th>Open</th><th>Download</th></tr></thead><tbody>
    ${runs.map((r,i)=>{const st=r.status||{};return html`<tr key=${i}>
      <td><a href=${r.href}>${r.run_id}</a></td><td>${r.date||""}</td><td>${r.stand||""}</td><td>${r.type||""}</td>
      <td>${st.vuln?html`<span className="pill b-vuln">${st.vuln} vuln</span> `:""}
          ${st.safe?html`<span className="pill b-safe">${st.safe} safe</span> `:""}
          ${st.not_tested?html`<span className="pill b-not-tested">${st.not_tested} not-tested</span>`:""}</td>
      <td><a className=rowact href=${r.href}>open run <${Icon} n=arrow s=13/></a></td>
      <td><a className=iconbtn href=${archiveHref(r.href)} download title="Download this run as a self-contained zip (report + findings + evidence)"><${Icon} n=download s=14/> zip</a></td></tr>`;})}</tbody></table>`;
}

function Matrix() {
  const m = H.matrix || {}; const F=m.findings||[], R=m.runs||[], C=m.cells||{};
  if (!F.length) return null;
  const col = {open:"#f8d7da", regressed:"#ffe0b2", new:"#ffe0b2", fixed:"#d4edda", inconclusive:"#fff3cd"};
  return html`<div><h2>Finding status over time</h2>
    <table className=t><tr><th>Finding</th>${R.map(r=>html`<th key=${r}>${r.slice(0,10)}</th>`)}</tr>
      ${F.map((f,i)=>html`<tr key=${i}><td><span className=${"pill "+sevcol(f.severity)}>${f.severity||""}</span> ${f.title||f.id}</td>
        ${R.map(r=>{const st=C[f.id+"|"+r]||"";return html`<td key=${r} style=${{background:col[st]||"#fff"}}>${st}</td>`;})}</tr>`)}
    </table></div>`;
}

function Programs() {
  const p = H.programs || {};
  const names = Object.keys(p).filter(k=>p[k] && p[k].length);
  if (!names.length) return null;
  return html`<div>${names.map(prog=>html`<div key=${prog}>
    <h3>${prog}</h3><ul>${p[prog].map((f,i)=>html`<li key=${i}><span className=${"pill "+sevcol(f.severity)}>${f.severity||"DOC"}</span>
      <a href=${f.href}> ${f.label}</a> <a href=${f.href} download title="Download this report" className=rowact style=${{marginLeft:"4px"}}><${Icon} n=download s=13/></a></li>`)}</ul></div>`)}</div>`;
}

function App() {
  const [tab,setTab] = useState("runs");
  const tabs=[["runs","Runs"],["findings","Findings by component"],["matrix","Status matrix"]];
  const Body={runs:Runs, findings:Programs, matrix:Matrix}[tab];
  const nReports = Object.values(H.programs||{}).reduce((n,a)=>n+a.length,0);
  return html`<div className=wrap>
    <div className=apphead>
      <h1 className=brand><${Icon} n=shield s=26/> DAST — Reports</h1>
      <div className=spacer></div>
      <a className="iconbtn pri" href="triage.html"><${Icon} n=arrow s=15/> Open triage board</a>
    </div>
    <p className=sub>Engagement ${H.engagement||"—"} · ${ (H.runs||[]).length } run(s) · ${ nReports } report file(s) — the triage board holds the de-duplicated finding queue.</p>
    <div className=tabs>${tabs.map(([k,l])=>html`<div key=${k} className=${"tab"+(tab===k?" on":"")} role=tab tabindex=0
        onClick=${()=>setTab(k)} onKeyDown=${e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();setTab(k);}}}>${l}</div>`)}</div>
    <div className=panel><${Body}/></div>
  </div>`;
}
ReactDOM.createRoot(document.getElementById("root")).render(html`<${App}/>`);
