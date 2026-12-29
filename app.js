"use strict";
/* ResolveAI Helpdesk demo.
   Rule-based AI triage adapted (simplified) from the AI Service Desk Agent
   Python project: keyword intent scoring, ITIL impact x urgency priority,
   SLA targets, escalation rules, KB suggestions, draft replies.
   Human-in-the-loop: nothing is "sent" until an agent approves it. */

const RULES = {
  password_reset:{category:"Identity & Access",label:"Password / account lockout",phrases:{"forgot password":5,"reset password":5,"locked out":5,"account locked":5,"password":3,"cannot sign in":3,"login failed":3,"mfa":3,"authenticator":3}},
  vpn_connectivity:{category:"Network",label:"VPN connectivity",phrases:{"vpn":5,"anyconnect":4,"globalprotect":4,"forticlient":4,"remote access":3,"tunnel":2}},
  email_outlook:{category:"Email & Collaboration",label:"Outlook / Microsoft 365",phrases:{"outlook":5,"not receiving mail":5,"not receiving email":5,"mailbox":4,"email":3,"teams":3,"onedrive":3,"microsoft 365":3,"m365":3}},
  printer:{category:"Printing",label:"Printer",phrases:{"printer":5,"print queue":4,"paper jam":4,"printing":4,"spooler":4,"toner":3,"scanner":2}},
  slow_pc:{category:"Endpoint",label:"Slow / freezing PC",phrases:{"laptop is slow":5,"pc is slow":5,"slow":4,"freezing":4,"high cpu":4,"disk full":4,"blue screen":4,"not responding":3,"takes forever":3}},
  network_connectivity:{category:"Network",label:"Network outage",phrases:{"no internet":5,"internet down":5,"network down":5,"wi-fi":4,"wifi":4,"ethernet":3,"dns":3,"dhcp":3,"cannot connect":3}},
  software_install:{category:"Software",label:"Software request",phrases:{"install":4,"installation":4,"software request":4,"uninstall":3,"license":2,"licence":2}},
  hardware_fault:{category:"Hardware",label:"Hardware fault",phrases:{"screen cracked":4,"monitor":3,"keyboard":3,"battery":3,"charger":3,"docking station":3,"mouse":2,"headset":2}},
  security_incident:{category:"Security",label:"Security incident",phrases:{"ransomware":8,"phishing":6,"compromised":6,"malware":6,"hacked":6,"suspicious email":5,"clicked a link":4,"virus":4}},
  access_request:{category:"Identity & Access",label:"Access request",phrases:{"access request":5,"need access":4,"create account":4,"disable account":4,"permission":3,"shared folder":3,"new joiner":3,"onboarding":3}}
};
const HIGH_IMPACT=["entire office","whole office","all users","everyone","whole team","entire team","floor","branch","server down","production down","pos down","billing stopped","nobody can work"];
const HIGH_URGENCY=["urgent","asap","immediately","cannot work","can't work","blocked","deadline","client waiting","critical","nobody can work"];
const LOW_URGENCY=["when you get time","no rush","not urgent","whenever possible","next week"];
const PRIORITY_MATRIX={"high|high":"P1","high|medium":"P2","high|low":"P3","medium|high":"P2","medium|medium":"P3","medium|low":"P3","low|high":"P3","low|medium":"P3","low|low":"P4"};
const SLA_TARGETS={P1:{response:0.25,resolution:4},P2:{response:1,resolution:8},P3:{response:4,resolution:24},P4:{response:8,resolution:72}};
const TEAM_BY_INTENT={password_reset:"Identity & Access (L2)",access_request:"Identity & Access (L2)",vpn_connectivity:"Network (L2)",network_connectivity:"Network (L2)",email_outlook:"Microsoft 365 Admin (L2)",printer:"Desktop Support (L2)",slow_pc:"Desktop Support (L2)",hardware_fault:"Desktop Support (L2) / Vendor",software_install:"Desktop Support (L2)",security_incident:"Security Team",other:"Service Desk Lead"};

const KB={
  vpn_connectivity:{title:"KB-101 · VPN keeps disconnecting",steps:["Confirm normal internet works with VPN disconnected.","Note the exact VPN error code and client version.","Restart the VPN client and retry once; re-check MFA approval.","Test on a mobile hotspot to isolate home ISP/router.","Escalate to Network L2 if many remote users fail together."]},
  password_reset:{title:"KB-102 · Password reset & account lockout",steps:["Verify identity through the approved process — never ask for the password.","Unlock the account in AD/Entra ID and force a password change at next sign-in.","Check for stale credentials on phone/mail apps causing repeat lockouts.","Confirm the user can sign in and MFA works."]},
  email_outlook:{title:"KB-103 · Outlook not receiving email",steps:["Check Microsoft 365 service health and mailbox quota.","Confirm webmail works — separates account vs Outlook profile issues.","Check Outlook connection status; restart Outlook, then rebuild profile if needed.","Escalate to M365 Admin if mail flow affects multiple users."]},
  printer:{title:"KB-104 · Printer jam / stuck queue",steps:["Clear the jam and check paper/toner.","Restart the print spooler and clear stuck jobs.","Print a test page from the device panel, then from a PC.","Escalate to Desktop Support/vendor for repeated hardware faults."]},
  slow_pc:{title:"KB-105 · Slow or freezing laptop",steps:["Check Task Manager: CPU, memory, disk and top processes.","Check free disk space and pending Windows updates; restart once.","Disable heavy startup apps; scan for malware if behaviour is unusual.","Escalate to Desktop Support if disk health or RAM errors appear."]},
  network_connectivity:{title:"KB-106 · No internet / network down",steps:["Confirm scope: one device, one floor, or whole site?","Check switch/AP status lights and recent changes.","Test wired vs Wi-Fi; check DHCP/DNS assignment.","Escalate to Network L2 immediately for site-wide impact."]},
  security_incident:{title:"KB-107 · Suspected phishing — do not troubleshoot",steps:["Tell the user to stop interacting with the message/link.","Do not delete the email; preserve headers for Security.","Reset credentials only on Security Team instruction.","Escalate to Security Team immediately."]},
  software_install:{title:"KB-108 · Approved software install",steps:["Confirm the software is on the approved list and licensed.","Install from the approved source / software centre.","Verify first launch with the user and record version."]},
  hardware_fault:{title:"KB-109 · Hardware fault",steps:["Swap-test cable/peripheral to isolate the faulty part.","Check warranty/asset tag before ordering parts.","Provide a loaner if the user is blocked; escalate to vendor."]},
  access_request:{title:"KB-110 · Access request",steps:["Confirm manager/owner approval for the resource.","Grant least-privilege access via group membership.","Confirm access works with the user; record approval on ticket."]},
  other:{title:"KB-100 · General triage",steps:["Clarify symptom, scope, error message and business impact.","Check recent changes and whether others are affected.","Route to Service Desk Lead for manual triage."]}
};

function contains(text,phrase){
  const esc=phrase.replace(/[.*+?^${}()|[\]\\]/g,"\\$&");
  return new RegExp("(?<![a-z0-9])"+esc+"(?![a-z0-9])","i").test(text);
}
function classify(subject,description,affectedUsers){
  const subj=(subject||"").toLowerCase(), body=(description||"").toLowerCase(), text=subj+" "+body;
  const scores={},signals={};
  for(const [intent,rule] of Object.entries(RULES)){
    let total=0;const matched=[];
    for(const [phrase,w] of Object.entries(rule.phrases)){
      if(contains(subj,phrase)){total+=w*2;matched.push(phrase);}
      else if(contains(body,phrase)){total+=w;matched.push(phrase);}
    }
    if(total){scores[intent]=total;signals[intent]=matched;}
  }
  let intent="other",confidence=0.2,matchedSignals=[];
  const ranked=Object.entries(scores).sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0]));
  if(ranked.length){
    intent=ranked[0][0];
    const top=ranked[0][1], runner=ranked[1]?ranked[1][1]:0;
    confidence=Math.round((top/(top+runner+2))*100)/100;
    matchedSignals=signals[intent];
  }
  const users=Number(affectedUsers)||1;
  const impact=(users>=10||HIGH_IMPACT.some(p=>contains(text,p)))?"high":(users>=3?"medium":"low");
  const urgency=LOW_URGENCY.some(p=>contains(text,p))?"low":(HIGH_URGENCY.some(p=>contains(text,p))?"high":"medium");
  let priority=PRIORITY_MATRIX[impact+"|"+urgency];
  if(intent==="security_incident"&&(priority==="P3"||priority==="P4"))priority="P2";
  return {intent,label:intent==="other"?"General enquiry":RULES[intent].label,
    category:intent==="other"?"General":RULES[intent].category,
    priority,impact,urgency,confidence,matchedSignals};
}
function slaRisk(priority,createdAt,now){
  const t=SLA_TARGETS[priority];const ageH=Math.max(0,((now||Date.now())-createdAt)/3600000);
  const frac=ageH/t.resolution;
  const risk=frac>=1?"breached":frac>=0.8?"high":frac>=0.5?"medium":"low";
  return {responseH:t.response,resolutionH:t.resolution,ageH:Math.round(ageH*10)/10,risk,
    remainingH:Math.round((t.resolution-ageH)*10)/10};
}
function escalation(ticket,cls){
  const text=(ticket.subject+" "+ticket.description).toLowerCase();const reasons=[];
  if(cls.intent==="security_incident")reasons.push("Possible security incident — Security must assess before L1 changes anything.");
  if(cls.priority==="P1")reasons.push("P1 priority (high impact + high urgency).");
  if(cls.impact==="high"&&ticket.affectedUsers>=10)reasons.push(ticket.affectedUsers+" users affected — likely infrastructure, not one device.");
  if(["server down","production down","data loss","lost data"].some(p=>text.includes(p)))reasons.push("Possible server/data-loss impact beyond L1 scope.");
  if(cls.confidence<0.3&&cls.intent==="other")reasons.push("Low classification confidence — needs human triage.");
  if(["still not working","third time","again and again","escalate"].some(p=>text.includes(p)))reasons.push("Repeat/unresolved issue reported by the user.");
  return {escalate:reasons.length>0,targetTeam:reasons.length?TEAM_BY_INTENT[cls.intent]:null,reasons};
}
function draftReply(ticket,cls,kb){
  const first=(ticket.requester||"there").split(" ")[0];
  if(cls.intent==="security_incident")
    return "Hi "+first+", thank you for reporting this quickly. Please do not click anything else in that message and do not delete it. I have escalated this to our Security Team as "+ticket.id+" ("+cls.priority+") and they will guide the next steps. If you entered your password anywhere, please tell us immediately — but never share the password itself.";
  const steps=kb.steps.slice(0,3).map((s,i)=>(i+1)+". "+s).join("\n");
  return "Hi "+first+", thanks for contacting IT Support. I've logged this as "+ticket.id+" ("+cls.priority+" · "+cls.label+") and I'm looking into it now.\n\nPlease try / confirm:\n"+steps+"\n\nReply here with the result (and any exact error message) and I'll take it from there. — IT Service Desk";
}
function triage(ticket){
  const cls=classify(ticket.subject,ticket.description,ticket.affectedUsers);
  const kb=KB[cls.intent]||KB.other;
  const esc=escalation(ticket,cls);
  return {...ticket,classification:cls,kb,escalation:esc,
    draft:draftReply(ticket,cls,kb),
    status:esc.escalate?"Escalated":"Triaged"};
}
function metrics(tickets,now){
  const open=tickets.filter(t=>t.status!=="Resolved");
  return {total:tickets.length,open:open.length,
    p1p2:open.filter(t=>["P1","P2"].includes(t.classification.priority)).length,
    escalated:tickets.filter(t=>t.status==="Escalated").length,
    resolved:tickets.filter(t=>t.status==="Resolved").length,
    slaRisk:open.filter(t=>["high","breached"].includes(slaRisk(t.classification.priority,t.createdAt,now).risk)).length,
    aiTriaged:tickets.length?Math.round(100*tickets.filter(t=>t.classification.confidence>=0.5).length/tickets.length):0};
}
function seedTickets(now){
  const h=3600000;
  const raw=[
    ["INC-1042","No internet for the entire office floor — urgent","Network down for the entire office. All users on this floor have no internet, Wi-Fi and ethernet both fail. Urgent, nobody can work.","Arun Kumar","phone",25,now-0.6*h],
    ["INC-1041","Suspicious email — I clicked a link","I received a suspicious email asking me to verify my account and I clicked a link and entered my details. It might be phishing.","Sara Thomas","email",1,now-1.2*h],
    ["INC-1040","VPN keeps disconnecting while working from home","The VPN connects for a few minutes then drops. Normal internet works fine without VPN. I cannot access shared drives and I am blocked.","Priya Sharma","whatsapp",1,now-2*h],
    ["INC-1039","Locked out — forgot password","I forgot my password and now my account is locked out. Login failed three times on my laptop.","Rohan Mehta","whatsapp",1,now-3*h],
    ["INC-1038","Outlook not receiving email","Outlook shows disconnected since morning and I am not receiving mail. Colleagues are getting email normally.","Divya Nair","email",1,now-5*h],
    ["INC-1037","Printer paper jam, jobs stuck in print queue","The office printer has a paper jam and all jobs are stuck in the print queue. No rush, we can use the other printer today.","Imran Sheikh","chat",4,now-7*h],
    ["INC-1036","Laptop is slow and freezing","My laptop is slow, apps keep not responding and it takes forever to start. Task Manager shows high CPU.","Kavya Reddy","chat",1,now-26*h],
    ["INC-1035","Software install request for next week","Please install the approved PDF editor on my laptop when you get time. No rush, next week is fine.","Vikram Rao","email",1,now-30*h]
  ];
  return raw.map(([id,subject,description,requester,channel,affectedUsers,createdAt])=>
    triage({id,subject,description,requester,channel,affectedUsers,createdAt,
      thread:[{from:"customer",text:description,at:createdAt}]}));
}

if(typeof module!=="undefined"&&module.exports){
  module.exports={classify,slaRisk,escalation,draftReply,triage,metrics,seedTickets,KB,RULES,SLA_TARGETS};
}

/* ---------------- Browser UI ---------------- */
if(typeof document!=="undefined"){
  const KEY="resolveai-helpdesk-demo-v1";
  let tickets,selectedId,activeChannel="whatsapp";
  const $=id=>document.getElementById(id);
  const escHtml=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const chanLabel={whatsapp:"WhatsApp",email:"Email",chat:"Web chat",phone:"Phone"};
  function save(){try{localStorage.setItem(KEY,JSON.stringify(tickets));}catch(e){}}
  function load(){
    try{const raw=localStorage.getItem(KEY);if(raw){tickets=JSON.parse(raw);if(Array.isArray(tickets)&&tickets.length)return;}}catch(e){}
    tickets=seedTickets(Date.now());save();
  }
  function toast(msg){const t=$("toast");t.textContent=msg;t.classList.remove("hidden");setTimeout(()=>t.classList.add("hidden"),3200);}
  function ageLabel(ts){const m=Math.max(1,Math.round((Date.now()-ts)/60000));return m<60?m+"m ago":m<1440?Math.round(m/60)+"h ago":Math.round(m/1440)+"d ago";}
  function slaBadge(t){const s=slaRisk(t.classification.priority,t.createdAt);
    return '<span class="sla '+s.risk+'">SLA '+(s.remainingH<0?"breached "+Math.abs(s.remainingH)+"h ago":s.remainingH+"h left")+"</span>";}

  function renderMetrics(){
    const m=metrics(tickets);
    $("metrics").innerHTML=[
      [m.open,"Open tickets"],[m.p1p2,"P1 / P2 open"],[m.escalated,"Escalated"],
      [m.slaRisk,"SLA at risk"],[m.resolved,"Resolved"],[m.aiTriaged+"%","AI triage ≥50% conf."]
    ].map(([v,l])=>'<div class="metric"><b>'+v+"</b><span>"+l+"</span></div>").join("");
  }
  function filtered(){
    const q=$("searchInput").value.toLowerCase(),st=$("statusFilter").value,
      pr=$("priorityFilter").value,ch=$("channelFilter").value;
    return tickets.filter(t=>(!st||t.status===st)&&(!pr||t.classification.priority===pr)&&(!ch||t.channel===ch)&&
      (!q||(t.id+" "+t.subject+" "+t.description+" "+t.requester).toLowerCase().includes(q)))
      .sort((a,b)=>a.classification.priority.localeCompare(b.classification.priority)||b.createdAt-a.createdAt);
  }
  function renderQueue(){
    const list=filtered();
    $("queueCount").textContent=list.length+" shown";
    $("ticketList").innerHTML=list.length?list.map(t=>
      '<button class="ticket-card'+(t.id===selectedId?" selected":"")+'" data-id="'+t.id+'">'+
      '<div class="row"><span class="badge '+t.classification.priority+'">'+t.classification.priority+"</span>"+
      '<span class="badge chan-badge">'+chanLabel[t.channel]+"</span>"+
      '<span class="badge status-badge">'+escHtml(t.status)+"</span><span class=\"spacer\"></span>"+slaBadge(t)+"</div>"+
      "<h3>"+escHtml(t.subject)+"</h3><p>"+t.id+" · "+escHtml(t.requester)+" · "+ageLabel(t.createdAt)+" · "+escHtml(t.classification.label)+"</p></button>"
    ).join(""):'<div class="empty">No tickets match. Try clearing search/filters.</div>';
    document.querySelectorAll(".ticket-card").forEach(c=>c.onclick=()=>{selectedId=c.dataset.id;render();});
  }
  function renderDetail(){
    const t=tickets.find(x=>x.id===selectedId)||tickets[0];
    if(!t){$("detailPanel").innerHTML='<div class="empty">No tickets yet.</div>';return;}
    selectedId=t.id;const c=t.classification,s=slaRisk(c.priority,t.createdAt);
    $("detailPanel").innerHTML=
      '<div class="row"><span class="badge '+c.priority+'">'+c.priority+'</span><span class="badge chan-badge">'+chanLabel[t.channel]+'</span>'+
      '<span class="badge status-badge">'+escHtml(t.status)+'</span><span class="spacer"></span>'+slaBadge(t)+"</div>"+
      "<h2>"+escHtml(t.subject)+"</h2>"+
      '<p class="muted">'+t.id+" · "+escHtml(t.requester)+" · "+t.affectedUsers+" user(s) affected · "+ageLabel(t.createdAt)+"</p>"+
      '<div class="ai-box"><h3>🤖 AI triage <span class="muted">(rule-based, auditable)</span></h3><div class="ai-grid">'+
      "<div><span>Intent</span><b>"+escHtml(c.label)+"</b></div>"+
      "<div><span>Category</span><b>"+escHtml(c.category)+"</b></div>"+
      "<div><span>Impact × Urgency</span><b>"+c.impact+" × "+c.urgency+" → "+c.priority+"</b></div>"+
      "<div><span>SLA target</span><b>Respond "+s.responseH+"h · Resolve "+s.resolutionH+"h</b></div>"+
      "<div><span>Confidence</span><b>"+Math.round(c.confidence*100)+'%</b><div class="confbar"><i style="width:'+Math.round(c.confidence*100)+'%"></i></div></div>'+
      "<div><span>Signals</span><b>"+escHtml(c.matchedSignals.join(", ")||"—")+"</b></div>"+
      "</div></div>"+
      (t.escalation.escalate?'<div class="esc"><b>⬆ Escalation recommended → '+escHtml(t.escalation.targetTeam)+"</b><br>"+t.escalation.reasons.map(escHtml).join("<br>")+"</div>":"")+
      '<div class="kb"><h3>📚 '+escHtml(t.kb.title)+"</h3><ol>"+t.kb.steps.map(x=>"<li>"+escHtml(x)+"</li>").join("")+"</ol></div>"+
      '<div class="thread">'+t.thread.map(m=>'<div class="msg '+m.from+'"><small>'+(m.from==="customer"?escHtml(t.requester):m.from==="agent"?"IT Service Desk (human-approved)":"System")+" · "+chanLabel[t.channel]+" · "+ageLabel(m.at)+"</small>"+escHtml(m.text)+"</div>").join("")+"</div>"+
      '<div class="draft-label">AI draft reply — edit, then approve &amp; send</div>'+
      '<textarea id="draftBox" rows="7">'+escHtml(t.draft)+"</textarea>"+
      '<div class="actions">'+
      '<button class="btn primary" id="approveBtn">✓ Approve &amp; send via '+chanLabel[t.channel]+"</button>"+
      '<button class="btn" id="escalateBtn">Escalate</button>'+
      '<button class="btn green" id="resolveBtn">Mark resolved</button>'+
      '<button class="btn ghost" id="retriageBtn">Re-run AI triage</button></div>';
    $("approveBtn").onclick=()=>{
      const text=$("draftBox").value.trim();if(!text)return;
      t.thread.push({from:"agent",text,at:Date.now()});
      if(t.status!=="Escalated")t.status="Waiting on user";
      save();render();toast("Reply sent to "+t.requester+" via "+chanLabel[t.channel]+" ("+t.id+")");
      pushChat("agent","["+t.id+"] "+text);
    };
    $("escalateBtn").onclick=()=>{t.status="Escalated";
      t.thread.push({from:"system",text:"Escalated to "+(t.escalation.targetTeam||TEAM_BY_INTENT[c.intent])+".",at:Date.now()});
      save();render();toast(t.id+" escalated.");};
    $("resolveBtn").onclick=()=>{t.status="Resolved";
      t.thread.push({from:"system",text:"Marked resolved by agent.",at:Date.now()});
      save();render();toast(t.id+" resolved 🎉");};
    $("retriageBtn").onclick=()=>{Object.assign(t,triage({...t}));save();render();toast("AI triage re-run for "+t.id);};
  }
  function pushChat(from,text){
    const log=$("chatLog");const d=document.createElement("div");
    d.className="msg "+from;d.innerHTML="<small>"+(from==="customer"?"Customer":from==="agent"?"IT Service Desk":"ResolveAI")+" · "+chanLabel[activeChannel]+"</small>"+escHtml(text);
    log.appendChild(d);log.scrollTop=log.scrollHeight;
  }
  function createTicket(subject,description,requester,channel,affectedUsers){
    const n=1043+tickets.filter(t=>Number(t.id.split("-")[1])>=1043).length;
    const t=triage({id:"INC-"+n,subject,description,requester,channel,
      affectedUsers:Number(affectedUsers)||1,createdAt:Date.now(),
      thread:[{from:"customer",text:description,at:Date.now()}]});
    tickets.unshift(t);selectedId=t.id;save();render();
    return t;
  }
  function render(){renderMetrics();renderQueue();renderDetail();}

  load();selectedId=(tickets[0]||{}).id;render();
  pushChat("system","Hi! Describe your IT issue and I'll create a ticket, triage it with AI, and route it to the right team.");
  ["searchInput","statusFilter","priorityFilter","channelFilter"].forEach(id=>$(id).addEventListener("input",renderQueue));
  document.querySelectorAll(".chan").forEach(b=>b.onclick=()=>{
    document.querySelectorAll(".chan").forEach(x=>x.classList.remove("active"));
    b.classList.add("active");activeChannel=b.dataset.channel;
    pushChat("system","Channel switched to "+chanLabel[activeChannel]+". New messages will arrive as "+chanLabel[activeChannel]+" tickets.");
  });
  document.querySelectorAll(".quick-prompts button").forEach(b=>b.onclick=()=>{$("chatInput").value=b.dataset.prompt;$("chatInput").focus();});
  $("chatForm").onsubmit=e=>{
    e.preventDefault();
    const text=$("chatInput").value.trim();if(!text)return;
    const name=$("chatName").value.trim()||"Customer";
    pushChat("customer",text);
    const subject=text.length>70?text.slice(0,67)+"…":text;
    const t=createTicket(subject,text,name,activeChannel,1);
    $("chatInput").value="";
    setTimeout(()=>pushChat("system","Ticket "+t.id+" created · "+t.classification.priority+" · "+t.classification.label+
      " · SLA resolve "+SLA_TARGETS[t.classification.priority].resolutionH+"h"+
      (t.escalation.escalate?" · Escalated to "+t.escalation.targetTeam:"")+
      ". An agent will review the AI draft before replying."),350);
    toast("Ticket "+t.id+" created & AI-triaged ("+t.classification.priority+")");
  };
  $("newTicketBtn").onclick=()=>$("modalBackdrop").classList.remove("hidden");
  $("cancelModal").onclick=()=>$("modalBackdrop").classList.add("hidden");
  $("modalBackdrop").addEventListener("click",e=>{if(e.target.id==="modalBackdrop")$("modalBackdrop").classList.add("hidden");});
  $("ticketForm").onsubmit=e=>{
    e.preventDefault();const f=new FormData(e.target);
    const t=createTicket(f.get("subject"),f.get("description"),f.get("requester"),f.get("channel"),f.get("affectedUsers"));
    $("modalBackdrop").classList.add("hidden");e.target.reset();
    toast("Ticket "+t.id+" created & AI-triaged ("+t.classification.priority+")");
  };
  $("resetBtn").onclick=()=>{tickets=seedTickets(Date.now());selectedId=tickets[0].id;save();render();toast("Demo reset to sample tickets.");};
  setInterval(renderMetrics,60000);
}
