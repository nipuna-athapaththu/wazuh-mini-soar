"use strict";
let token = "";
const $ = id => document.getElementById(id);
const make = (tag,text,cls) => {const e=document.createElement(tag);e.textContent=text||"";if(cls)e.className=cls;return e;};
async function request(path,body){
  const options={headers:{"Authorization":"Bearer "+token}};
  if(body){options.method="POST";options.headers["Content-Type"]="application/json";options.body=JSON.stringify(body)}
  const response=await fetch(path,options);const data=await response.json();if(!response.ok)throw Error(data.error||"Request failed");return data;
}
const date = ts => new Date(ts*1000).toLocaleString();
function render(data){
  ["events","incidents","pending","contained","policy_denied"].forEach(k=>$(k).textContent=data.metrics[k]||0);
  const q=$("queue");q.replaceChildren();
  if(!data.incidents.length)q.append(make("p","No incidents yet. Run the demo or ingest Wazuh alerts.","empty"));
  for(const i of data.incidents){
    const card=make("article","","incident"),content=make("div"),buttons=make("div","","buttons");
    content.append(make("h3",i.source+" · Agent "+i.agent),make("p",i.detection+" · observed failures "+i.failures,"meta"),make("p",i.reason+" · "+date(i.last_seen)));
    let context={};try{context=JSON.parse(i.context)}catch{}
    content.append(make("p",(context.scope||"")+" · "+(context.indicator||"")+" · "+i.id.slice(0,10)),make("p",i.detail||""));
    buttons.append(make("span",i.state.replaceAll("_"," "),"pill "+i.state));
    let actions=[];
    if(i.state==="pending")actions=["approve","reject"];
    if(i.state==="policy_denied")actions=["reject"];
    if(i.state==="approved"&&i.mode==="simulation")actions=["apply","reject"];
    if(["contained","response_error"].includes(i.state)&&i.mode==="simulation")actions=["rollback"];
    for(const a of actions){const b=make("button",a[0].toUpperCase()+a.slice(1),a==="reject"?"secondary":"");
      b.addEventListener("click",async()=>{b.disabled=true;try{const result=await request("/api/action",{id:i.id,action:a});await refresh("Action: "+result.state)}catch(e){$("message").textContent=e.message;b.disabled=false}});buttons.append(b)}
    card.append(content,buttons);q.append(card);
  }
  const t=$("timeline");t.replaceChildren();if(!data.audit.length)t.append(make("p","No audit entries.","empty"));
  for(const a of data.audit){const r=make("div","","audit");r.append(make("p",date(a.ts)),make("strong",a.action),make("p",a.actor+" · "+a.detail+" · "+a.incident.slice(0,10)));t.append(r)}
}
async function refresh(message="Session connected."){
  if(!token)return;
  try{render(await request("/api/state"));$("message").textContent=message}catch(e){$("message").textContent=e.message}
}
$("connect").addEventListener("click",()=>{token=$("token").value.trim();$("token").value="";refresh()});
$("refresh").addEventListener("click",()=>refresh());
