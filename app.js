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

/* ---------------- L2 ----------------
   Escalated tickets move to an L2 queue with an auto-generated escalation
   package (so L2 never re-asks L1 questions), a domain runbook checklist,
   a named L2 engineer, its own SLA clock and root-cause workflow. */
const L2_ENGINEERS=[
  {name:"Ananya Rao",team:"Network (L2)",skills:"LAN/WAN · DNS/DHCP · VPN gateways"},
  {name:"Rohit Verma",team:"Identity & Access (L2)",skills:"Active Directory · Entra ID · MFA"},
  {name:"Sneha Pillai",team:"Microsoft 365 Admin (L2)",skills:"Exchange Online · Teams · SharePoint"},
  {name:"Arjun Malhotra",team:"Desktop Support (L2)",skills:"Windows endpoint · Intune · hardware"},
  {name:"Farah Khan",team:"Security Team",skills:"Phishing · endpoint security · incident response"},
  {name:"Muzammil Shariff",team:"Service Desk Lead",skills:"Triage · escalation · vendor coordination"}
];
const L2_STATUSES=["Investigating","Root cause identified","Fix in progress","Workaround provided","Resolved"];
const L2_SLA={P1:{response:0.5,resolution:4},P2:{response:1,resolution:8},P3:{response:4,resolution:24},P4:{response:8,resolution:72}};
const RUNBOOKS={
  identity:{title:"RB-L2-ID · Active Directory / Entra ID",domain:"AD / Identity",steps:[
    "Check account status, lockout source and last bad-password events in AD/Entra sign-in logs.",
    "Verify group memberships, conditional-access and MFA registration state.",
    "Check replication / sync health (AD replication, Entra Connect) if changes are not applying.",
    "Test with a known-good account to separate user vs policy vs device.",
    "Apply fix (unlock/reset/policy correction), confirm sign-in with user, document root cause."]},
  m365:{title:"RB-L2-M365 · Microsoft 365 / Exchange",domain:"Microsoft 365",steps:[
    "Check M365 service health, mailbox quota, licence assignment and mail-flow rules.",
    "Run message trace for the affected sender/recipient pair; check quarantine.",
    "Verify Outlook profile vs webmail, cached mode, add-ins and autodiscover.",
    "Check DNS records (MX/SPF/DKIM/DMARC) if external mail is affected.",
    "Apply fix, send test mail both ways, confirm with user, document root cause."]},
  network:{title:"RB-L2-NET · LAN/WAN outage",domain:"Network",steps:[
    "Confirm blast radius: users, floor, site, wired vs Wi-Fi; check monitoring alerts.",
    "Check core/access switch, AP controller and ISP link status; review recent changes.",
    "Verify DHCP scopes/leases, DNS resolution and gateway reachability from an affected device.",
    "Fail over / restart faulty component per change process; engage ISP with circuit ID if WAN.",
    "Validate with affected users, monitor 30 min, document root cause and prevention."]},
  vpn:{title:"RB-L2-VPN · Remote access / VPN",domain:"VPN",steps:[
    "Check VPN gateway health, licence/session count and recent config changes.",
    "Review gateway logs for the user's disconnect reason codes and MFA timeouts.",
    "Compare split-tunnel routes/DNS; test from a second network (hotspot).",
    "Check client version and endpoint firewall/antivirus interference.",
    "Apply fix, have user reconnect and test shared resources, document root cause."]},
  endpoint:{title:"RB-L2-END · Windows endpoint",domain:"Endpoint",steps:[
    "Collect diagnostics: CPU/RAM/disk, top processes, disk health (SMART), event-log errors.",
    "Check Windows updates, drivers, startup apps and endpoint-protection scan results.",
    "Test in clean boot / another user profile to isolate profile vs OS vs hardware.",
    "Repair (SFC/DISM, profile rebuild, part swap) or reimage per policy; provide loaner if blocked.",
    "Benchmark with user, confirm issue gone, document root cause."]},
  security:{title:"RB-L2-SEC · Security incident",domain:"Security",steps:[
    "Preserve evidence: original message/headers, device state, sign-in logs. Do not delete.",
    "Contain: revoke sessions/tokens, force password reset, isolate device if instructed.",
    "Hunt for impact: mailbox rules, forwarding, other recipients, anomalous sign-ins.",
    "Eradicate and recover accounts/devices; confirm MFA re-registration.",
    "Close with incident summary, user guidance and prevention actions."]},
  general:{title:"RB-L2-GEN · General L2 investigation",domain:"General",steps:[
    "Reproduce the issue and confirm exact error, scope and business impact.",
    "Review recent changes, logs and similar past tickets/KB articles.",
    "Isolate the failing component by swap-testing or known-good comparison.",
    "Apply fix or workaround; validate with the user.",
    "Document root cause and update the KB."]}
};
function runbookFor(intent){
  const map={password_reset:"identity",access_request:"identity",email_outlook:"m365",
    network_connectivity:"network",vpn_connectivity:"vpn",slow_pc:"endpoint",
    printer:"endpoint",hardware_fault:"endpoint",software_install:"endpoint",
    security_incident:"security"};
  return RUNBOOKS[map[intent]||"general"];
}
const MOCK_LOGS={
  network_connectivity:["Switch SW-FLR2-01: uplink flapping, CRC errors rising (mock log)","DHCP scope 10.20.4.0/24: 92% utilised (mock)","AP controller: 6 APs on floor 2 offline since 09:41 (mock)"],
  vpn_connectivity:["VPN gateway: session terminated, reason=DPD timeout (mock log)","MFA push approved after 48s — near timeout (mock)","Client version one release behind current (mock)"],
  email_outlook:["Message trace: mail delivered to mailbox, Outlook cached mode stale (mock)","Mailbox quota at 87% (mock)","No M365 service-health incident for tenant (mock)"],
  password_reset:["AD event 4740 lockout, caller computer = user's phone mail app (mock)","3 bad-password events in 10 min (mock)"],
  security_incident:["Message headers preserved; sender domain fails DMARC alignment (mock)","No mailbox forwarding rules found yet — hunt in progress (mock)"],
  slow_pc:["Disk at 96% capacity; top process = antivirus scan + Teams (mock)","SMART: no errors; RAM pressure high with 16 GB (mock)"]
};
function pickL2Engineer(team){
  return (L2_ENGINEERS.find(e=>team&&team.startsWith(e.team))||L2_ENGINEERS[L2_ENGINEERS.length-1]).name;
}
function defaultL2(ticket,cls,esc,now){
  const rb=runbookFor(cls.intent);
  return {status:"Investigating",assignee:pickL2Engineer(esc.targetTeam),
    team:esc.targetTeam||TEAM_BY_INTENT[cls.intent],escalatedAt:now||Date.now(),
    runbook:rb.title,domain:rb.domain,
    checklist:rb.steps.map(label=>({label,done:false})),
    rootCause:"",workaround:"",fix:"",resolvedAt:null};
}
function escalateToL2(ticket,now){
  const cls=ticket.classification||classify(ticket.subject,ticket.description,ticket.affectedUsers);
  const esc=ticket.escalation&&ticket.escalation.escalate?ticket.escalation
    :{escalate:true,targetTeam:TEAM_BY_INTENT[cls.intent],reasons:["Escalated by L1 agent for L2 investigation."]};
  ticket.tier="L2";ticket.status="Escalated";ticket.escalation=esc;
  if(!ticket.l2)ticket.l2=defaultL2(ticket,cls,esc,now);
  ticket.escalationPackage=escalationPackage(ticket);
  return ticket;
}
function escalationPackage(ticket){
  const c=ticket.classification||classify(ticket.subject,ticket.description,ticket.affectedUsers);
  const kb=ticket.kb||KB[c.intent]||KB.other;
  const esc=ticket.escalation||{targetTeam:TEAM_BY_INTENT[c.intent],reasons:[]};
  return {
    summary:ticket.id+" · "+c.priority+" · "+c.label+" — "+ticket.subject,
    impact:c.impact+" impact × "+c.urgency+" urgency; "+ticket.affectedUsers+" user(s) affected; requester "+ticket.requester+" via "+ticket.channel+".",
    symptoms:ticket.description,
    stepsTried:(ticket.stepsTried&&ticket.stepsTried.length?ticket.stepsTried:kb.steps.slice(0,3))
      .map(s=>"L1 checked: "+s),
    logs:MOCK_LOGS[c.intent]||["No automated diagnostics attached — L2 to collect logs (mock)."],
    environment:"Windows endpoint · Microsoft 365 / Entra ID · office LAN + VPN (fictional demo environment)",
    escalationReasons:esc.reasons&&esc.reasons.length?esc.reasons:["Beyond L1 scope — needs L2 investigation."],
    requestedAction:"L2 ("+(esc.targetTeam||TEAM_BY_INTENT[c.intent])+") to investigate root cause, provide workaround/fix, and update the ticket. KB so far: "+kb.title,
    generatedAt:new Date().toISOString()
  };
}
function l2Sla(ticket,now){
  if(!ticket.l2)return null;
  const t=L2_SLA[ticket.classification.priority];
  const end=ticket.l2.resolvedAt||now||Date.now();
  const ageH=Math.max(0,(end-ticket.l2.escalatedAt)/3600000);
  const frac=ageH/t.resolution;
  return {responseH:t.response,resolutionH:t.resolution,ageH:Math.round(ageH*10)/10,
    remainingH:Math.round((t.resolution-ageH)*10)/10,
    risk:ticket.l2.status==="Resolved"?"met":frac>=1?"breached":frac>=0.8?"high":frac>=0.5?"medium":"low"};
}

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
  const out={...ticket,classification:cls,kb,escalation:esc,
    draft:ticket.draft&&ticket.l2?ticket.draft:draftReply(ticket,cls,kb),
    tier:esc.escalate?"L2":"L1",
    status:ticket.status==="Resolved"?"Resolved":esc.escalate?"Escalated":"Triaged"};
  if(esc.escalate){
    out.l2=ticket.l2||defaultL2(out,cls,esc,ticket.createdAt);
    out.escalationPackage=escalationPackage(out);
  }
  return out;
}
function metrics(tickets,now){
  const open=tickets.filter(t=>t.status!=="Resolved");
  const l2=tickets.filter(t=>t.tier==="L2"||t.l2);
  const l2Resolved=l2.filter(t=>t.status==="Resolved"||(t.l2&&t.l2.status==="Resolved"));
  return {total:tickets.length,open:open.length,
    p1p2:open.filter(t=>["P1","P2"].includes(t.classification.priority)).length,
    escalated:tickets.filter(t=>t.status==="Escalated").length,
    resolved:tickets.filter(t=>t.status==="Resolved").length,
    slaRisk:open.filter(t=>["high","breached"].includes(slaRisk(t.classification.priority,t.createdAt,now).risk)).length,
    aiTriaged:tickets.length?Math.round(100*tickets.filter(t=>t.classification.confidence>=0.5).length/tickets.length):0,
    l1Handled:tickets.length-l2.length,
    l1Deflection:tickets.length?Math.round(100*(tickets.length-l2.length)/tickets.length):0,
    l2Total:l2.length,l2Open:l2.filter(t=>t.status!=="Resolved").length,
    l2Resolved:l2Resolved.length,
    l2ResolutionRate:l2.length?Math.round(100*l2Resolved.length/l2.length):0,
    l2SlaRisk:l2.filter(t=>t.status!=="Resolved"&&["high","breached"].includes((l2Sla(t,now)||{}).risk)).length,
    aiResolved:tickets.filter(t=>t.resolvedBy==="AI").length,
    aiResolutionRate:tickets.length?Math.round(100*tickets.filter(t=>t.resolvedBy==="AI").length/tickets.length):0,
    aiTarget:AI_RESOLUTION_TARGET,
    aiEligible:tickets.filter(t=>autoResolutionEligible(t).eligible).length};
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
  const sources=["servicenow","zendesk","jira","freshdesk","connectwise","servicenow","zendesk",null];
  const tickets=raw.map(([id,subject,description,requester,channel,affectedUsers,createdAt],i)=>{
    const src=sources[i%sources.length];
    return triage({id,subject,description,requester,channel,affectedUsers,createdAt,
      sourceSystem:src,externalId:src?externalIdFor(src,{id}):null,
      thread:[{from:"customer",text:description,at:createdAt}]});
  });
  /* Demo variety across tiers: outage + phishing auto-escalate to L2,
     slow PC is manually escalated mid-investigation, software request
     is resolved at L1 (deflection). */
  const outage=tickets[0],phishing=tickets[1],slowPc=tickets[6],software=tickets[7];
  if(outage.l2){outage.l2.checklist[0].done=true;outage.l2.checklist[1].done=true;
    outage.l2.workaround="Moved floor to backup Wi-Fi SSID while switch is investigated.";}
  if(phishing.l2){phishing.l2.status="Root cause identified";phishing.l2.checklist[0].done=true;
    phishing.l2.rootCause="Credential-harvest phishing page; user submitted password (fictional).";}
  escalateToL2(slowPc,now-20*h);
  slowPc.l2.checklist[0].done=true;
  slowPc.thread.push({from:"system",text:"Escalated to Desktop Support (L2) with escalation package — L1 checks did not resolve slowness.",at:now-20*h});
  software.status="Resolved";software.tier="L1";software.resolvedBy="AI";software.resolvedAt=now-28*h;
  software.thread.push({from:"ai",text:"All set — glad the approved PDF editor installed and opened correctly. I'll close this ticket; reply if you need anything else.",at:now-28*h});
  return tickets;
}


/* ---------------- AI auto-resolution ----------------
   Goal: the AI solves the majority of routine issues conversationally —
   empathetic, step-by-step guided troubleshooting with clarifying
   questions and a "did that fix it?" check after every step — and only
   hands over to a human (L1) or L2 when confidence is low, the issue is
   security/P1, or guided steps are exhausted. Low-risk intents only;
   password flow is guidance only and never asks for a password. */
const AI_CONFIDENCE_THRESHOLD=0.5;
const AI_RESOLUTION_TARGET=60; /* % of tickets the AI aims to resolve itself */
const AUTO_RESOLVE_INTENTS=["password_reset","email_outlook","printer","vpn_connectivity","slow_pc","software_install"];
const GUIDED_FLOWS={
  vpn_connectivity:{empathy:"VPN dropping mid-work is so frustrating — let's get you reconnected.",
    clarify:"Quick check first: is your normal internet working fine when the VPN is disconnected?",
    steps:[
      {try:"Please fully close the VPN client, reopen it, sign in again and approve the MFA prompt on your phone. Then try opening a shared drive or internal page.",check:"Did the VPN connect and stay connected this time?"},
      {try:"Let's isolate the network: switch your laptop to your phone hotspot for a minute and connect the VPN again. This tells us if your home router/ISP is dropping the tunnel.",check:"Did it stay connected on the hotspot?"},
      {try:"One more: restart your laptop, then connect VPN before opening Outlook/Teams, so nothing grabs the connection first.",check:"Is the VPN stable now?"}],
    success:"Brilliant — you're back in. If it drops again, reply here and I'll reopen this with everything we've already tried, so you won't repeat yourself."},
  email_outlook:{empathy:"No email coming through can stall your whole morning — let's sort it.",
    clarify:"First, can you open your mailbox in webmail (outlook.office.com) and see new emails there?",
    steps:[
      {try:"Good, that means your account is fine and it's the Outlook app. Please close Outlook completely, wait 10 seconds, reopen it and watch the bottom status bar until it says 'Connected'.",check:"Are new emails arriving in Outlook now?"},
      {try:"Let's clear a stuck sync: in Outlook go to Send/Receive → Update Folder, then check your mailbox isn't full under File → Info.",check:"Did mail start flowing?"},
      {try:"Last step before I bring in a human: restart your laptop and open Outlook first, before other apps.",check:"Is Outlook receiving mail now?"}],
    success:"Lovely, mail is flowing again. I'll close this ticket — just reply if it stops again and we'll pick up where we left off."},
  printer:{empathy:"Printer trouble right when you need it — classic. Let's clear it together.",
    clarify:"Is there a paper jam or error showing on the printer's own screen right now?",
    steps:[
      {try:"Please clear any jammed paper gently, check paper and toner, close all covers, then print a test page from the printer panel itself.",check:"Did the test page print from the panel?"},
      {try:"Now let's clear stuck jobs: on your PC open the print queue, cancel all jobs, then send one small test print.",check:"Did your test print come out?"},
      {try:"Restart the printer (off, wait 20 seconds, on), wait until it shows Ready, and try once more.",check:"Is printing working now?"}],
    success:"Perfect, you're printing again. I'll close this — reply here if the queue sticks again."},
  password_reset:{empathy:"Being locked out is stressful, especially with work waiting. I'll guide you — and I will never ask for your password.",
    clarify:"Are you seeing 'account locked' or is it saying the password itself is incorrect?",
    steps:[
      {try:"Please wait 15 minutes without trying again (repeated attempts extend the lock), then use the official self-service password reset page from a browser and set a new password.",check:"Were you able to reset it and sign in?"},
      {try:"A common culprit: your phone mail app still using the old password and re-locking you. Please update the password in your phone's mail/Teams apps too, then try signing in on the laptop.",check:"Can you sign in now without it locking again?"},
      {try:"Try signing in to webmail in a private/incognito browser window to confirm the new password itself works.",check:"Did webmail accept the new password?"}],
    success:"You're back in — great. I'll close this ticket. If it locks again, reply here and I'll check what's triggering it."},
  slow_pc:{empathy:"A slow, freezing laptop makes everything painful. Let's speed it up.",
    clarify:"Is it slow all the time, or mainly when specific apps (like Teams/Outlook) are open?",
    steps:[
      {try:"Please save your work and restart the laptop fully (not just close the lid) — that clears stuck processes and pending updates.",check:"Is it noticeably faster after the restart?"},
      {try:"Open Task Manager (Ctrl+Shift+Esc) and tell me the top app under CPU/Memory. Meanwhile close any apps you don't need right now.",check:"Has it settled down?"},
      {try:"Check free disk space in File Explorer — if the C: drive is nearly full, empty the Recycle Bin and Downloads of anything you don't need.",check:"Is performance acceptable now?"}],
    success:"Glad it's responsive again. I'll close this — reply if it slows down and I'll escalate with today's findings attached."},
  software_install:{empathy:"Happy to get that installed for you.",
    clarify:"Is this software on your team's approved list, as far as you know?",
    steps:[
      {try:"Please open the company Software Centre / approved apps portal, search for the app, and click Install. It usually takes a few minutes.",check:"Did it install and open correctly?"},
      {try:"If it's still installing, give it five more minutes on a stable connection, then restart the app once.",check:"Is it working now?"}],
    success:"All set — enjoy. I'll close this ticket; reply if you need anything else installed."}
};
function autoResolutionEligible(ticket){
  const c=ticket.classification||classify(ticket.subject,ticket.description,ticket.affectedUsers);
  const esc=ticket.escalation||escalation(ticket,c);
  if(c.intent==="security_incident")return {eligible:false,reason:"Security incident — human/Security Team only, never auto-resolved."};
  if(c.priority==="P1")return {eligible:false,reason:"P1 — human-led response, AI assists only."};
  if(esc.escalate)return {eligible:false,reason:"Escalation criteria met ("+(esc.reasons[0]||"beyond L1 scope")+") — route to L2."};
  if(!AUTO_RESOLVE_INTENTS.includes(c.intent))return {eligible:false,reason:"Intent '"+c.label+"' is not in the low-risk auto-resolution set."};
  if(c.confidence<AI_CONFIDENCE_THRESHOLD)return {eligible:false,reason:"Confidence "+Math.round(c.confidence*100)+"% is below the "+Math.round(AI_CONFIDENCE_THRESHOLD*100)+"% auto-resolution threshold — human triage."};
  return {eligible:true,reason:"Low-risk "+c.label+", confidence "+Math.round(c.confidence*100)+"% ≥ "+Math.round(AI_CONFIDENCE_THRESHOLD*100)+"% threshold."};
}
function startGuidedSession(ticket){
  const flow=GUIDED_FLOWS[ticket.classification.intent];
  const first=(ticket.requester||"there").split(" ")[0];
  ticket.aiSession={intent:ticket.classification.intent,step:-1,status:"clarifying",
    answers:[],startedAt:Date.now(),confidence:ticket.classification.confidence};
  ticket.status="AI resolving";
  const message="Hi "+first+", I'm ResolveAI — I'll stay with you on this. "+flow.empathy+
    "\n\nI've logged it as "+ticket.id+" ("+ticket.classification.priority+"). "+flow.clarify;
  ticket.thread.push({from:"ai",text:message,at:Date.now()});
  return message;
}
const YES_WORDS=["yes","yeah","yep","works","working","fixed","resolved","done","sorted","now it works","it worked","ok now","good now"];
const NO_WORDS=["no","nope","still","not working","didn't","didnt","doesn't","doesnt","same","failed","error","stuck"];
function guidedReply(ticket,userText){
  const s=ticket.aiSession;
  if(!s||s.status==="resolved"||s.status==="handoff")
    return {action:"none",message:""};
  const flow=GUIDED_FLOWS[s.intent];
  const text=" "+String(userText||"").toLowerCase()+" ";
  const saidYes=YES_WORDS.some(w=>text.includes(w));
  const saidNo=NO_WORDS.some(w=>text.includes(w));
  s.answers.push({step:s.step,text:String(userText||""),at:Date.now()});
  ticket.thread.push({from:"customer",text:String(userText||""),at:Date.now()});
  /* After a fix step, a yes means resolved by AI. */
  if(s.step>=0&&saidYes&&!saidNo){
    s.status="resolved";ticket.status="Resolved";ticket.resolvedBy="AI";
    ticket.resolvedAt=Date.now();
    const message=flow.success+"\n\n(Ticket "+ticket.id+" resolved by AI · no human needed. Reply any time to reopen.)";
    ticket.thread.push({from:"ai",text:message,at:Date.now()});
    return {action:"resolved",message};
  }
  s.step+=1;
  if(s.step>=flow.steps.length){
    s.status="handoff";
    const toL2=ticket.classification.priority==="P2";
    if(toL2){escalateToL2(ticket);}
    else{ticket.status="Triaged";ticket.tier="L1";}
    const message="Thanks for trying those with me — I don't want to keep you going in circles. "+
      "I'm handing this to a human "+(toL2?"L2 engineer":"agent")+" with a full summary of everything we tried, so you won't have to repeat yourself. "+
      "Ticket "+ticket.id+" stays open and they'll pick it up from here.";
    ticket.thread.push({from:"ai",text:message,at:Date.now()});
    return {action:toL2?"handoff_l2":"handoff_l1",message};
  }
  s.status="guiding";
  const ack=s.step===0?"Thanks, that helps me narrow it down. ":"Okay, thanks for checking — let's try the next thing. ";
  const message=ack+flow.steps[s.step].try+"\n\n"+flow.steps[s.step].check;
  ticket.thread.push({from:"ai",text:message,at:Date.now()});
  return {action:"continue",message};
}
function aiHandoffMessage(ticket){
  const gate=autoResolutionEligible(ticket);
  const first=(ticket.requester||"there").split(" ")[0];
  if(ticket.classification.intent==="security_incident")
    return "Hi "+first+", thank you for telling us quickly — please don't click anything else in that message and don't delete it. "+
      "I've escalated "+ticket.id+" straight to our Security Team; a human will guide you from here. Never share your password with anyone.";
  if(ticket.tier==="L2")
    return "Hi "+first+", I've logged this as "+ticket.id+" ("+ticket.classification.priority+") and sent it directly to our L2 team with a full summary — "+
      "this one needs a specialist, and I don't want to waste your time on basic steps. They'll update you here.";
  return "Hi "+first+", I've logged this as "+ticket.id+" and a human agent will take it from here — "+
    "I want to be sure we get this right rather than guess. They'll reply on this thread.";
}

/* ---------------- Integrations (mock) ----------------
   ResolveAI sits ON TOP of an existing ITSM: inbound webhooks/API poll,
   AI triage, human approval, then write-back of note/tags/priority/assignment.
   All calls here are simulated — no network, no credentials. */
const INTEGRATIONS={
  servicenow:{name:"ServiceNow",short:"SNOW",ticketLabel:"Incident",idPrefix:"INC",color:"#62d84e",
    auth:"OAuth 2.0 / Table API",inbound:"Business Rule / Flow Designer webhook",
    priorityMap:{P1:"1 - Critical",P2:"2 - High",P3:"3 - Moderate",P4:"4 - Low"},
    statusMap:{"New":"New","Triaged":"In Progress","AI resolving":"In Progress","Waiting on user":"On Hold","Escalated":"In Progress","Resolved":"Resolved","Investigating":"In Progress","Root cause identified":"In Progress","Fix in progress":"In Progress","Workaround provided":"On Hold"}},
  zendesk:{name:"Zendesk",short:"ZD",ticketLabel:"Ticket",idPrefix:"#",color:"#03363d",
    auth:"OAuth / API token (REST)",inbound:"Trigger + webhook target",
    priorityMap:{P1:"urgent",P2:"high",P3:"normal",P4:"low"},
    statusMap:{"New":"new","Triaged":"open","AI resolving":"open","Waiting on user":"pending","Escalated":"open","Resolved":"solved","Investigating":"open","Root cause identified":"open","Fix in progress":"open","Workaround provided":"pending"}},
  jira:{name:"Jira Service Management",short:"JSM",ticketLabel:"Issue",idPrefix:"IT-",color:"#2684ff",
    auth:"OAuth 2.0 (3LO) / API token",inbound:"Automation rule webhook",
    priorityMap:{P1:"Highest",P2:"High",P3:"Medium",P4:"Low"},
    statusMap:{"New":"To Do","Triaged":"In Progress","AI resolving":"In Progress","Waiting on user":"Waiting for customer","Escalated":"In Progress","Resolved":"Done","Investigating":"In Progress","Root cause identified":"In Progress","Fix in progress":"In Progress","Workaround provided":"Waiting for customer"}},
  freshdesk:{name:"Freshdesk",short:"FD",ticketLabel:"Ticket",idPrefix:"#FD-",color:"#25c16f",
    auth:"API key (REST)",inbound:"Automation webhook",
    priorityMap:{P1:"4 - Urgent",P2:"3 - High",P3:"2 - Medium",P4:"1 - Low"},
    statusMap:{"New":"Open","Triaged":"Open","AI resolving":"Open","Waiting on user":"Pending","Escalated":"Open","Resolved":"Resolved","Investigating":"Open","Root cause identified":"Open","Fix in progress":"Open","Workaround provided":"Pending"}},
  connectwise:{name:"ConnectWise Manage",short:"CW",ticketLabel:"Service Ticket",idPrefix:"#CW-",color:"#00a3e0",
    auth:"API member keys",inbound:"Callback / webhook",
    priorityMap:{P1:"Priority 1 - Critical",P2:"Priority 2 - High",P3:"Priority 3 - Normal",P4:"Priority 4 - Low"},
    statusMap:{"New":"New","Triaged":"In Progress","AI resolving":"In Progress","Waiting on user":"Waiting on Client","Escalated":"Escalated","Resolved":"Closed","Investigating":"In Progress","Root cause identified":"In Progress","Fix in progress":"In Progress","Workaround provided":"Waiting on Client"}}
};
function externalIdFor(system,ticket){
  const cfg=INTEGRATIONS[system];if(!cfg)return null;
  const n=Number(String(ticket.id).split("-")[1])||1000;
  if(system==="servicenow")return "INC"+String(n).padStart(7,"0");
  if(system==="zendesk")return "#"+(48000+n);
  if(system==="jira")return "IT-"+n;
  if(system==="freshdesk")return "#FD-"+(12000+n);
  return "#CW-"+(90000+n);
}
function aiTags(ticket){
  const c=ticket.classification;
  return ["resolveai","ai-triaged",c.intent,c.category.toLowerCase().replace(/[^a-z]+/g,"-"),
    c.priority.toLowerCase(),ticket.tier==="L2"?"l2":"l1",
    ticket.escalation.escalate?"escalate":"l1-handle"];
}
function syncPayload(ticket,system,action){
  const cfg=INTEGRATIONS[system];const c=ticket.classification;
  const base={system:cfg.name,external_id:ticket.externalId||externalIdFor(system,ticket),
    resolveai_id:ticket.id,action:action||"push_ai_triage"};
  if(action==="push_note")return {...base,internal_note:
    "[ResolveAI] "+c.label+" · "+c.priority+" (impact "+c.impact+" × urgency "+c.urgency+
    ", confidence "+Math.round(c.confidence*100)+"%). KB: "+ticket.kb.title+
    (ticket.escalation.escalate?". Escalate → "+ticket.escalation.targetTeam:"")};
  if(action==="push_tags_priority")return {...base,tags:aiTags(ticket),
    priority:cfg.priorityMap[c.priority],category:c.category};
  if(action==="push_assignment")return {...base,
    assignment_group:ticket.escalation.escalate?ticket.escalation.targetTeam:"Service Desk L1",
    status:cfg.statusMap[ticket.status]||ticket.status};
  if(action==="push_reply")return {...base,public_reply:ticket.draft,status:cfg.statusMap["Waiting on user"]};
  if(action==="push_escalation_package"){
    const pkg=ticket.escalationPackage||escalationPackage(ticket);
    return {...base,assignment_group:ticket.l2?ticket.l2.team:ticket.escalation.targetTeam,
      assigned_to:ticket.l2?ticket.l2.assignee:null,
      status:cfg.statusMap[ticket.l2?ticket.l2.status:"Investigating"],
      priority:cfg.priorityMap[c.priority],tags:aiTags(ticket),
      internal_note:"[ResolveAI escalation package] "+pkg.summary+"\nImpact: "+pkg.impact+
        "\nSteps tried:\n- "+pkg.stepsTried.join("\n- ")+"\nLogs:\n- "+pkg.logs.join("\n- ")+
        "\nEnvironment: "+pkg.environment+"\nRequested: "+pkg.requestedAction};
  }
  if(action==="push_l2_update"){
    const l2=ticket.l2||{};
    return {...base,assignment_group:l2.team||ticket.escalation.targetTeam,
      assigned_to:l2.assignee||null,
      status:cfg.statusMap[l2.status]||cfg.statusMap[ticket.status]||ticket.status,
      priority:cfg.priorityMap[c.priority],tags:aiTags(ticket),
      internal_note:"[ResolveAI L2 update] Status: "+(l2.status||"Investigating")+
        " · Engineer: "+(l2.assignee||"unassigned")+" · Runbook: "+(l2.runbook||"—")+
        "\nRoot cause: "+(l2.rootCause||"under investigation")+
        "\nWorkaround: "+(l2.workaround||"none yet")+"\nFix: "+(l2.fix||"pending")};
  }
  return {...base,internal_note:syncPayload(ticket,system,"push_note").internal_note,
    tags:aiTags(ticket),priority:cfg.priorityMap[c.priority],
    assignment_group:ticket.escalation.escalate?ticket.escalation.targetTeam:"Service Desk L1",
    status:cfg.statusMap[ticket.l2?ticket.l2.status:ticket.status]||ticket.status,
    tier:ticket.tier||"L1",
    ...(ticket.l2?{assigned_to:ticket.l2.assignee,l2_status:ticket.l2.status}:{})};
}
const WEBHOOK_SAMPLES=[
  {subject:"VPN keeps disconnecting for remote user",description:"VPN drops every few minutes, user blocked from shared drives.",requester:"Meera Joshi"},
  {subject:"Outlook not receiving email",description:"Outlook disconnected since morning, webmail works.",requester:"Arjun Patel"},
  {subject:"Suspicious email clicked",description:"User clicked a link in a suspicious email, possible phishing.",requester:"Nina George"},
  {subject:"Printer jobs stuck in queue",description:"Printer paper jam cleared but print queue still stuck.",requester:"Omar Farouk"}
];
function webhookEvent(system,eventType,seq){
  const cfg=INTEGRATIONS[system];const sample=WEBHOOK_SAMPLES[(seq||0)%WEBHOOK_SAMPLES.length];
  const fake={id:"INC-"+(2000+(seq||0))};
  return {event:eventType,system:cfg.name,received_at:new Date().toISOString(),
    external_id:externalIdFor(system,fake),
    ticket:{subject:sample.subject,description:sample.description,requester:sample.requester,
      channel:system==="zendesk"||system==="freshdesk"?"email":"chat",affectedUsers:1}};
}

if(typeof module!=="undefined"&&module.exports){
  module.exports={classify,slaRisk,escalation,draftReply,triage,metrics,seedTickets,KB,RULES,SLA_TARGETS,INTEGRATIONS,externalIdFor,aiTags,syncPayload,webhookEvent,L2_ENGINEERS,L2_STATUSES,L2_SLA,RUNBOOKS,runbookFor,escalationPackage,escalateToL2,l2Sla,GUIDED_FLOWS,AUTO_RESOLVE_INTENTS,AI_CONFIDENCE_THRESHOLD,AI_RESOLUTION_TARGET,autoResolutionEligible,startGuidedSession,guidedReply,aiHandoffMessage};
}

/* ---------------- Browser UI ---------------- */
if(typeof document!=="undefined"){
  const KEY="resolveai-helpdesk-demo-v3",IKEY="resolveai-integrations-v1";
  let tickets,selectedId,activeChannel="whatsapp",webhookSeq=0,queueTier="all",activeAiTicketId=null;
  let integrations={servicenow:true,zendesk:true,jira:false,freshdesk:false,connectwise:false};
  let syncLog=[];
  try{const saved=JSON.parse(localStorage.getItem(IKEY)||"null");
    if(saved){integrations=saved.integrations||integrations;syncLog=saved.syncLog||[];}}catch(e){}
  function saveIntegrations(){try{localStorage.setItem(IKEY,JSON.stringify({integrations,syncLog:syncLog.slice(0,40)}));}catch(e){}}
  function logSync(system,action,detail){
    syncLog.unshift({at:Date.now(),system,action,detail});
    syncLog=syncLog.slice(0,40);saveIntegrations();renderSyncLog();
  }
  const $=id=>document.getElementById(id);
  const escHtml=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const chanLabel={whatsapp:"WhatsApp",email:"Email",chat:"Web chat",phone:"Phone"};
  function save(){try{localStorage.setItem(KEY,JSON.stringify(tickets));}catch(e){}}
  function load(){
    try{const raw=localStorage.getItem(KEY);if(raw){tickets=JSON.parse(raw);
      if(Array.isArray(tickets)&&tickets.length){
        tickets.forEach(t=>{if(!t.tier)t.tier=t.l2?"L2":"L1";
          if(t.tier==="L2"&&!t.l2)escalateToL2(t,t.createdAt);});
        return;}}}catch(e){}
    tickets=seedTickets(Date.now());save();
  }
  function toast(msg){const t=$("toast");t.textContent=msg;t.classList.remove("hidden");setTimeout(()=>t.classList.add("hidden"),3200);}
  function ageLabel(ts){const m=Math.max(1,Math.round((Date.now()-ts)/60000));return m<60?m+"m ago":m<1440?Math.round(m/60)+"h ago":Math.round(m/1440)+"d ago";}
  function slaBadge(t){const s=slaRisk(t.classification.priority,t.createdAt);
    return '<span class="sla '+s.risk+'">SLA '+(s.remainingH<0?"breached "+Math.abs(s.remainingH)+"h ago":s.remainingH+"h left")+"</span>";}

  function sourceBadge(t){
    if(!t.sourceSystem)return '<span class="badge src-badge">ResolveAI</span>';
    const cfg=INTEGRATIONS[t.sourceSystem];
    return '<span class="badge src-badge" title="'+cfg.name+' '+cfg.ticketLabel+'">'+cfg.short+" "+escHtml(t.externalId||externalIdFor(t.sourceSystem,t))+"</span>";
  }
  function renderIntegrations(){
    const connected=Object.values(integrations).filter(Boolean).length;
    $("integrationSummary").textContent=connected+" of 5 connected (mock)";
    $("integrationCards").innerHTML=Object.entries(INTEGRATIONS).map(([key,cfg])=>
      '<div class="integration-card'+(integrations[key]?" on":"")+'">'+
      '<div class="row"><span class="int-logo" style="background:'+cfg.color+'">'+cfg.short+"</span>"+
      '<b>'+cfg.name+'</b><span class="spacer"></span>'+
      '<span class="pill '+(integrations[key]?"green":"")+'">'+(integrations[key]?"● Connected":"○ Not connected")+"</span></div>"+
      '<p class="muted">'+cfg.ticketLabel+"s · "+cfg.auth+"<br>Inbound: "+cfg.inbound+"</p>"+
      '<button class="btn small '+(integrations[key]?"ghost":"primary")+'" data-int="'+key+'">'+
      (integrations[key]?"Disconnect":"Connect (mock)")+"</button></div>").join("");
    document.querySelectorAll("[data-int]").forEach(b=>b.onclick=()=>{
      const key=b.dataset.int;integrations[key]=!integrations[key];saveIntegrations();
      logSync(key,integrations[key]?"connected":"disconnected",
        INTEGRATIONS[key].name+(integrations[key]?" connected via "+INTEGRATIONS[key].auth+" (mock, no credentials)":" disconnected"));
      renderIntegrations();renderDetail();
      toast(INTEGRATIONS[key].name+(integrations[key]?" connected (mock)":" disconnected"));
    });
    $("webhookSystem").innerHTML=Object.entries(INTEGRATIONS)
      .map(([k,c])=>'<option value="'+k+'"'+(integrations[k]?"":" disabled")+">"+c.name+(integrations[k]?"":" (connect first)")+"</option>").join("");
  }
  function renderSyncLog(){
    const el=$("syncLog");if(!el)return;
    el.innerHTML=syncLog.length?syncLog.map(e=>
      '<div class="sync-entry"><span class="badge src-badge">'+INTEGRATIONS[e.system].short+"</span> "+
      '<b>'+escHtml(e.action)+'</b> <span class="muted">'+ageLabel(e.at)+'</span><br>'+escHtml(e.detail)+'</div>').join("")
      :'<div class="empty">No sync activity yet. Connect a system, push AI triage from a ticket, or fire a webhook.</div>';
  }
  function pushToSystem(t,system,action){
    const payload=syncPayload(t,system,action);
    if(!t.sourceSystem){t.sourceSystem=system;t.externalId=payload.external_id;}
    logSync(system,action,t.id+" → "+payload.external_id+" · "+JSON.stringify(payload).slice(0,140)+"…");
    t.thread.push({from:"system",text:"Synced to "+INTEGRATIONS[system].name+" "+payload.external_id+" ("+action.replaceAll("_"," ")+", mock).",at:Date.now()});
    save();render();toast("Pushed to "+INTEGRATIONS[system].name+" "+payload.external_id+" (mock)");
  }
  function renderMetrics(){
    const m=metrics(tickets);
    $("metrics").innerHTML=[
      [m.aiResolutionRate+"%","🤖 AI resolved (target "+m.aiTarget+"%)"],
      [m.l1Deflection+"%","L1 deflection (no L2)"],
      [m.open,"Open tickets"],[m.p1p2,"P1 / P2 open"],
      [m.l2Open,"L2 open · "+m.l2ResolutionRate+"% L2 resolved"],
      [m.slaRisk+m.l2SlaRisk,"SLA at risk (L1+L2)"],
      [m.resolved,"Resolved"],[m.aiTriaged+"%","AI triage ≥50% conf."]
    ].map(([v,l])=>'<div class="metric"><b>'+v+"</b><span>"+l+"</span></div>").join("");
  }
  function filtered(){
    const q=$("searchInput").value.toLowerCase(),st=$("statusFilter").value,
      pr=$("priorityFilter").value,ch=$("channelFilter").value;
    return tickets.filter(t=>(queueTier==="all"||(t.tier||"L1")===queueTier)&&
      (!st||t.status===st||(t.l2&&t.l2.status===st))&&(!pr||t.classification.priority===pr)&&(!ch||t.channel===ch)&&
      (!q||(t.id+" "+t.subject+" "+t.description+" "+t.requester).toLowerCase().includes(q)))
      .sort((a,b)=>a.classification.priority.localeCompare(b.classification.priority)||b.createdAt-a.createdAt);
  }
  function renderQueue(){
    const list=filtered();
    $("queueCount").textContent=list.length+" shown";
    document.querySelectorAll(".qtab").forEach(b=>{
      const tier=b.dataset.tier;
      const n=tier==="all"?tickets.length:tickets.filter(t=>(t.tier||"L1")===tier).length;
      b.textContent=(tier==="all"?"All":tier==="L1"?"L1 · AI + agents":"L2 · specialists")+" ("+n+")";
      b.classList.toggle("active",queueTier===tier);
      b.onclick=()=>{queueTier=tier;renderQueue();};
    });
    $("ticketList").innerHTML=list.length?list.map(t=>
      '<button class="ticket-card'+(t.id===selectedId?" selected":"")+'" data-id="'+t.id+'">'+
      '<div class="row"><span class="badge '+t.classification.priority+'">'+t.classification.priority+"</span>"+
      '<span class="badge chan-badge">'+chanLabel[t.channel]+"</span>"+
      '<span class="badge tier-badge">'+(t.tier||"L1")+"</span>"+
      '<span class="badge status-badge">'+escHtml(t.l2&&t.status==="Escalated"?t.l2.status:t.status)+"</span>"+
      (t.resolvedBy==="AI"?'<span class="badge ai-badge">🤖 AI resolved</span>':"")+sourceBadge(t)+'<span class="spacer"></span>'+slaBadge(t)+"</div>"+
      "<h3>"+escHtml(t.subject)+"</h3><p>"+t.id+" · "+escHtml(t.requester)+" · "+ageLabel(t.createdAt)+" · "+escHtml(t.classification.label)+"</p></button>"
    ).join(""):'<div class="empty">No tickets match. Try clearing search/filters.</div>';
    document.querySelectorAll(".ticket-card").forEach(c=>c.onclick=()=>{selectedId=c.dataset.id;render();});
  }
  function aiPanel(t){
    const gate=autoResolutionEligible(t);
    const sess=t.aiSession;
    let body="";
    if(t.resolvedBy==="AI")body='<p>✅ <b>Resolved by AI</b> through guided troubleshooting — no human needed. '+
      (sess?"Steps used: "+Math.max(0,sess.step+1)+" · answers remembered: "+sess.answers.length+".":"")+"</p>";
    else if(sess&&(sess.status==="clarifying"||sess.status==="guiding"))
      body='<p>💬 <b>AI is guiding the customer now</b> — step '+(sess.step+2)+' of the '+escHtml(t.classification.label)+
        ' flow, checking “did that fix it?” after each step. Continue in the Customer intake chat.</p>';
    else if(sess&&sess.status==="handoff")
      body='<p>🤝 AI tried the guided steps, then handed over with full context — customer does not repeat themselves.</p>';
    else body='<p>'+(gate.eligible?"✅ Eligible for AI auto-resolution.":"⛔ Not auto-resolved — human/L2 route.")+
      ' <span class="muted">'+escHtml(gate.reason)+"</span></p>"+
      (gate.eligible&&t.status!=="Resolved"?'<button class="btn small primary" id="startAiBtn">▶ Start AI guided resolution in chat</button>':"");
    return '<div class="ai-auto-box"><h3>🤖 AI auto-resolution <span class="muted">(target: AI resolves '+AI_RESOLUTION_TARGET+'% of tickets)</span></h3>'+body+"</div>";
  }
  function packagePanel(t){
    if(t.tier!=="L2")return "";
    const pkg=t.escalationPackage||escalationPackage(t);
    return '<div class="pkg-box"><h3>📦 Escalation package <span class="muted">(auto-generated for L2 — no re-asking)</span></h3>'+
      '<p><b>Summary:</b> '+escHtml(pkg.summary)+"<br><b>Impact:</b> "+escHtml(pkg.impact)+
      "<br><b>Symptoms:</b> "+escHtml(pkg.symptoms)+"</p>"+
      "<b>Steps already tried</b><ul>"+pkg.stepsTried.map(x=>"<li>"+escHtml(x)+"</li>").join("")+"</ul>"+
      "<b>Logs / diagnostics</b><ul>"+pkg.logs.map(x=>"<li>"+escHtml(x)+"</li>").join("")+"</ul>"+
      '<p><b>Environment:</b> '+escHtml(pkg.environment)+"<br><b>Why escalated:</b> "+
      escHtml(pkg.escalationReasons.join(" "))+"<br><b>Requested:</b> "+escHtml(pkg.requestedAction)+"</p>"+
      '<button class="btn small" id="copyPkgBtn">Copy package</button></div>';
  }
  function l2Panel(t){
    if(t.tier!=="L2"||!t.l2)return "";
    const l2=t.l2,sl=l2Sla(t);
    const done=l2.checklist.filter(x=>x.done).length;
    return '<div class="l2-box"><h3>🛠 L2 workspace — '+escHtml(l2.team)+"</h3>"+
      '<div class="l2-grid">'+
      '<label>Assigned L2 engineer<select id="l2Assignee">'+
        L2_ENGINEERS.map(e=>'<option'+(e.name===l2.assignee?" selected":"")+">"+e.name+"</option>").join("")+
        '</select><small class="muted">'+escHtml((L2_ENGINEERS.find(e=>e.name===l2.assignee)||{}).skills||"")+"</small></label>"+
      '<label>L2 status<select id="l2Status">'+
        L2_STATUSES.map(x=>'<option'+(x===l2.status?" selected":"")+">"+x+"</option>").join("")+"</select></label>"+
      '<div><span class="muted">L2 SLA</span><br><b>Respond '+sl.responseH+"h · Resolve "+sl.resolutionH+"h</b><br>"+
        '<span class="sla '+sl.risk+'">'+(l2.status==="Resolved"?"Resolved in "+sl.ageH+"h":sl.remainingH<0?"Breached "+Math.abs(sl.remainingH)+"h ago":sl.remainingH+"h left")+"</span></div>"+
      '<div><span class="muted">Runbook</span><br><b>'+escHtml(l2.runbook)+"</b><br>"+done+"/"+l2.checklist.length+" steps done</div>"+
      "</div>"+
      '<div class="checklist"><b>Root-cause checklist</b>'+
        l2.checklist.map((x,i)=>'<label><input type="checkbox" data-l2step="'+i+'"'+(x.done?" checked":"")+"> "+escHtml(x.label)+"</label>").join("")+
      "</div>"+
      '<label>Root cause<textarea id="l2RootCause" rows="2" placeholder="What actually caused it?">'+escHtml(l2.rootCause)+"</textarea></label>"+
      '<label>Workaround<textarea id="l2Workaround" rows="2" placeholder="Temporary relief for the user">'+escHtml(l2.workaround)+"</textarea></label>"+
      '<label>Fix applied<textarea id="l2Fix" rows="2" placeholder="Permanent fix / change made">'+escHtml(l2.fix)+"</textarea></label>"+
      '<div class="actions"><button class="btn small primary" id="saveL2Btn">Save L2 update</button>'+
      (t.sourceSystem&&integrations[t.sourceSystem]
        ?'<button class="btn small" id="pushL2Btn">Push L2 update to '+INTEGRATIONS[t.sourceSystem].name+"</button>"+
         '<button class="btn small" id="pushPkgBtn">Push escalation package to '+INTEGRATIONS[t.sourceSystem].name+"</button>"
        :'<span class="muted">Connect ServiceNow/Zendesk above to push L2 updates back.</span>')+
      "</div></div>";
  }
  function renderDetail(){
    const t=tickets.find(x=>x.id===selectedId)||tickets[0];
    if(!t){$("detailPanel").innerHTML='<div class="empty">No tickets yet.</div>';return;}
    selectedId=t.id;const c=t.classification,s=slaRisk(c.priority,t.createdAt);
    $("detailPanel").innerHTML=
      '<div class="row"><span class="badge '+c.priority+'">'+c.priority+'</span><span class="badge chan-badge">'+chanLabel[t.channel]+'</span>'+
      '<span class="badge tier-badge">'+(t.tier||"L1")+'</span>'+
      '<span class="badge status-badge">'+escHtml(t.l2&&t.status==="Escalated"?t.l2.status:t.status)+'</span>'+
      (t.resolvedBy==="AI"?'<span class="badge ai-badge">🤖 AI resolved</span>':"")+sourceBadge(t)+'<span class="spacer"></span>'+slaBadge(t)+"</div>"+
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
      aiPanel(t)+packagePanel(t)+l2Panel(t)+
      '<div class="kb"><h3>📚 '+escHtml(t.kb.title)+"</h3><ol>"+t.kb.steps.map(x=>"<li>"+escHtml(x)+"</li>").join("")+"</ol></div>"+
      '<div class="thread">'+t.thread.map(m=>'<div class="msg '+m.from+'"><small>'+(m.from==="customer"?escHtml(t.requester):m.from==="agent"?"IT Service Desk (human-approved)":m.from==="ai"?"ResolveAI (AI agent)":"System")+" · "+chanLabel[t.channel]+" · "+ageLabel(m.at)+"</small>"+escHtml(m.text)+"</div>").join("")+"</div>"+
      '<div class="draft-label">AI draft reply — edit, then approve &amp; send</div>'+
      '<textarea id="draftBox" rows="7">'+escHtml(t.draft)+"</textarea>"+
      '<div class="sync-box"><h3>🔌 Sync to existing ITSM (mock)</h3>'+
      (t.sourceSystem&&integrations[t.sourceSystem]
        ? '<p class="muted">Source: '+INTEGRATIONS[t.sourceSystem].name+" "+escHtml(t.externalId)+
          " · Priority maps to <b>"+INTEGRATIONS[t.sourceSystem].priorityMap[c.priority]+"</b>"+
          " · Status maps to <b>"+INTEGRATIONS[t.sourceSystem].statusMap[t.status]+"</b></p>"+
          '<div class="actions">'+
          '<button class="btn small" data-push="push_note">Push AI note</button>'+
          '<button class="btn small" data-push="push_tags_priority">Push tags + priority</button>'+
          '<button class="btn small" data-push="push_assignment">Push assignment</button>'+
          '<button class="btn small" data-push="push_ai_triage">Push full AI triage</button>'+
          (t.tier==="L2"?'<button class="btn small" data-push="push_escalation_package">Push escalation package</button>'+
            '<button class="btn small" data-push="push_l2_update">Push L2 update</button>':"")+'</div>'
        : '<p class="muted">'+(t.sourceSystem?INTEGRATIONS[t.sourceSystem].name+" is disconnected — reconnect above to sync.":
          "Native ResolveAI ticket. Connect a system above, then push it there.")+"</p>"+
          '<div class="actions">'+Object.keys(INTEGRATIONS).filter(k=>integrations[k])
            .map(k=>'<button class="btn small" data-push-to="'+k+'">Push to '+INTEGRATIONS[k].name+"</button>").join("")+"</div>")+
      "</div>"+
      '<div class="actions">'+
      '<button class="btn primary" id="approveBtn">✓ Approve &amp; send via '+chanLabel[t.channel]+"</button>"+
      '<button class="btn" id="escalateBtn">Escalate</button>'+
      '<button class="btn green" id="resolveBtn">Mark resolved</button>'+
      '<button class="btn ghost" id="retriageBtn">Re-run AI triage</button></div>';
    $("approveBtn").onclick=()=>{
      const text=$("draftBox").value.trim();if(!text)return;
      t.thread.push({from:"agent",text,at:Date.now()});
      if(t.status!=="Escalated")t.status="Waiting on user";
      if(t.sourceSystem&&integrations[t.sourceSystem])
        logSync(t.sourceSystem,"push_reply",t.id+" → "+t.externalId+" · human-approved reply written back (mock)");
      save();render();toast("Reply sent to "+t.requester+" via "+chanLabel[t.channel]+" ("+t.id+")");
      pushChat("agent","["+t.id+"] "+text);
    };
    $("escalateBtn").textContent=t.tier==="L2"?"Escalated to L2 ✓":"Escalate to L2";
    $("escalateBtn").onclick=()=>{
      escalateToL2(t);
      t.thread.push({from:"system",text:"Escalated to "+t.l2.team+" · assigned "+t.l2.assignee+" · escalation package auto-generated.",at:Date.now()});
      if(t.sourceSystem&&integrations[t.sourceSystem])
        logSync(t.sourceSystem,"push_escalation_package",t.id+" → "+t.externalId+" · L2 "+t.l2.team+" / "+t.l2.assignee+" (mock)");
      save();render();toast(t.id+" escalated to L2 — package ready for "+t.l2.assignee);};
    $("resolveBtn").onclick=()=>{t.status="Resolved";t.resolvedAt=Date.now();
      if(!t.resolvedBy)t.resolvedBy=t.tier==="L2"?"L2":"L1";
      if(t.l2){t.l2.status="Resolved";t.l2.resolvedAt=Date.now();
        if(!t.l2.fix)t.l2.fix="Resolved by "+t.l2.assignee+" (see thread).";}
      t.thread.push({from:"system",text:"Marked resolved by "+t.resolvedBy+".",at:Date.now()});
      if(t.sourceSystem&&integrations[t.sourceSystem])
        logSync(t.sourceSystem,t.tier==="L2"?"push_l2_update":"push_ai_triage",t.id+" → "+t.externalId+" · resolved by "+t.resolvedBy+" (mock)");
      save();render();toast(t.id+" resolved 🎉");};
    $("retriageBtn").onclick=()=>{Object.assign(t,triage({...t}));save();render();toast("AI triage re-run for "+t.id);};
    const startAi=$("startAiBtn");
    if(startAi)startAi.onclick=()=>{
      const msg=startGuidedSession(t);activeAiTicketId=t.id;save();render();
      pushChat("ai",msg);showAiQuickReplies();toast("AI guided resolution started for "+t.id);};
    const copyPkg=$("copyPkgBtn");
    if(copyPkg)copyPkg.onclick=()=>{
      const pkg=t.escalationPackage||escalationPackage(t);
      const text=JSON.stringify(pkg,null,2);
      if(navigator.clipboard)navigator.clipboard.writeText(text).catch(()=>{});
      toast("Escalation package copied");};
    if(t.tier==="L2"&&t.l2){
      const readL2=()=>{t.l2.assignee=$("l2Assignee").value;t.l2.status=$("l2Status").value;
        t.l2.rootCause=$("l2RootCause").value;t.l2.workaround=$("l2Workaround").value;t.l2.fix=$("l2Fix").value;
        if(t.l2.status==="Resolved"){t.status="Resolved";t.resolvedBy="L2";t.l2.resolvedAt=Date.now();}};
      $("l2Assignee").onchange=()=>{readL2();
        t.thread.push({from:"system",text:"L2 reassigned to "+t.l2.assignee+".",at:Date.now()});
        save();render();toast(t.id+" assigned to "+t.l2.assignee);};
      $("l2Status").onchange=()=>{readL2();
        t.thread.push({from:"system",text:"L2 status → "+t.l2.status+".",at:Date.now()});
        save();render();toast(t.id+" L2 status: "+t.l2.status);};
      document.querySelectorAll("[data-l2step]").forEach(cb=>cb.onchange=()=>{
        t.l2.checklist[Number(cb.dataset.l2step)].done=cb.checked;save();renderMetrics();renderQueue();});
      $("saveL2Btn").onclick=()=>{readL2();
        t.thread.push({from:"system",text:"L2 update by "+t.l2.assignee+": "+t.l2.status+
          (t.l2.rootCause?" · Root cause: "+t.l2.rootCause:"")+
          (t.l2.workaround?" · Workaround: "+t.l2.workaround:"")+
          (t.l2.fix?" · Fix: "+t.l2.fix:""),at:Date.now()});
        save();render();toast("L2 update saved for "+t.id);};
      const pushL2=$("pushL2Btn"),pushPkg=$("pushPkgBtn");
      if(pushL2)pushL2.onclick=()=>{readL2();save();pushToSystem(t,t.sourceSystem,"push_l2_update");};
      if(pushPkg)pushPkg.onclick=()=>pushToSystem(t,t.sourceSystem,"push_escalation_package");
    }
    document.querySelectorAll("[data-push]").forEach(b=>b.onclick=()=>pushToSystem(t,t.sourceSystem,b.dataset.push));
    document.querySelectorAll("[data-push-to]").forEach(b=>b.onclick=()=>pushToSystem(t,b.dataset.pushTo,"push_ai_triage"));
  }
  function pushChat(from,text){
    const log=$("chatLog");const d=document.createElement("div");
    d.className="msg "+from;d.innerHTML="<small>"+(from==="customer"?"Customer":from==="agent"?"IT Service Desk":from==="ai"?"ResolveAI · AI agent":"ResolveAI")+" · "+chanLabel[activeChannel]+"</small>"+escHtml(text);
    log.appendChild(d);log.scrollTop=log.scrollHeight;
  }
  function showAiQuickReplies(){
    const log=$("chatLog");const wrap=document.createElement("div");
    wrap.className="ai-quick";
    [["✓ Yes, that worked","Yes, that worked"],["✗ Still not working","Still not working"],["Not sure","Not sure"]]
    .forEach(([label,value])=>{
      const b=document.createElement("button");b.type="button";b.textContent=label;
      b.onclick=()=>{wrap.remove();submitChatText(value);};
      wrap.appendChild(b);
    });
    log.appendChild(wrap);log.scrollTop=log.scrollHeight;
  }
  function submitChatText(text){
    const name=$("chatName").value.trim()||"Customer";
    pushChat("customer",text);
    const active=tickets.find(t=>t.id===activeAiTicketId);
    if(active&&active.aiSession&&(active.aiSession.status==="clarifying"||active.aiSession.status==="guiding")){
      const res=guidedReply(active,text);selectedId=active.id;save();render();
      setTimeout(()=>{pushChat("ai",res.message);
        if(res.action==="continue")showAiQuickReplies();
        else{activeAiTicketId=null;
          toast(res.action==="resolved"?"🤖 AI resolved "+active.id+" — no human needed":
            active.id+" handed to "+(res.action==="handoff_l2"?"L2":"a human agent")+" with full context");}
      },350);
      return;
    }
    const subject=text.length>70?text.slice(0,67)+"…":text;
    const t=createTicket(subject,text,name,activeChannel,1);
    const gate=autoResolutionEligible(t);
    setTimeout(()=>{
      if(gate.eligible){
        const msg=startGuidedSession(t);activeAiTicketId=t.id;save();render();
        pushChat("ai",msg);showAiQuickReplies();
      }else{
        pushChat("ai",aiHandoffMessage(t));
        toast(t.id+" routed to "+(t.tier==="L2"?"L2":"human agent")+" — "+gate.reason);
      }
    },350);
    toast("Ticket "+t.id+" created · "+t.classification.priority+" · "+(gate.eligible?"AI resolving":"human/L2 route"));
  }
  function createTicket(subject,description,requester,channel,affectedUsers){
    const n=1043+tickets.filter(t=>Number(t.id.split("-")[1])>=1043).length;
    const t=triage({id:"INC-"+n,subject,description,requester,channel,
      affectedUsers:Number(affectedUsers)||1,createdAt:Date.now(),sourceSystem:null,externalId:null,
      thread:[{from:"customer",text:description,at:Date.now()}]});
    tickets.unshift(t);selectedId=t.id;save();render();
    return t;
  }
  function render(){renderMetrics();renderQueue();renderDetail();renderIntegrations();renderSyncLog();}

  load();selectedId=(tickets[0]||{}).id;render();
  pushChat("ai","Hi! I'm ResolveAI. Describe your IT issue and I'll try to solve it with you step by step — most routine issues we can fix together right here. For anything complex or security-related, I'll bring in a human or L2 specialist with a full summary.");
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
    $("chatInput").value="";
    submitChatText(text);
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
  $("fireWebhookBtn").onclick=()=>{
    const system=$("webhookSystem").value,eventType=$("webhookEvent").value;
    if(!system||!integrations[system]){toast("Connect that system first.");return;}
    const ev=webhookEvent(system,eventType,webhookSeq++);
    $("webhookPayload").textContent=JSON.stringify(ev,null,2);
    if(eventType==="ticket.created"){
      const t=createTicket(ev.ticket.subject,ev.ticket.description,ev.ticket.requester,ev.ticket.channel,ev.ticket.affectedUsers);
      t.sourceSystem=system;t.externalId=ev.external_id;save();render();
      logSync(system,"webhook ticket.created",ev.external_id+" → "+t.id+" · AI triaged "+t.classification.priority+" "+t.classification.label+" · write-back queued");
      toast("Webhook received: "+INTEGRATIONS[system].name+" "+ev.external_id+" → "+t.id+" AI-triaged");
    }else{
      logSync(system,"webhook "+eventType,ev.external_id+" · "+ev.ticket.subject+" (mock, no ticket created)");
      toast("Webhook "+eventType+" received from "+INTEGRATIONS[system].name+" (mock)");
    }
  };
  $("resetBtn").onclick=()=>{tickets=seedTickets(Date.now());selectedId=tickets[0].id;syncLog=[];save();saveIntegrations();render();toast("Demo reset to sample tickets.");};
  setInterval(renderMetrics,60000);
}
