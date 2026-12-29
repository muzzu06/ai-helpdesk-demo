"use strict";
const assert=require("assert");
const {classify,slaRisk,escalation,triage,metrics,seedTickets}=require("../app.js");
let passed=0;function check(name,fn){fn();passed++;console.log("ok -",name);}

check("VPN ticket classified P3 (low impact, high urgency=blocked)",()=>{
  const c=classify("VPN keeps disconnecting","VPN drops, I am blocked from work",1);
  assert.strictEqual(c.intent,"vpn_connectivity");assert.strictEqual(c.priority,"P3");
  assert.ok(c.confidence>0.5);assert.ok(c.matchedSignals.includes("vpn"));
});
check("office outage is P1 network",()=>{
  const c=classify("No internet for entire office floor - urgent","Network down, all users, nobody can work",25);
  assert.strictEqual(c.intent,"network_connectivity");assert.strictEqual(c.priority,"P1");
});
check("phishing is security, minimum P2",()=>{
  const c=classify("Suspicious email","I clicked a link, might be phishing",1);
  assert.strictEqual(c.intent,"security_incident");assert.ok(["P1","P2"].includes(c.priority));
});
check("low urgency software request is P4",()=>{
  const c=classify("Software install request","Please install PDF editor, no rush, next week",1);
  assert.strictEqual(c.intent,"software_install");assert.strictEqual(c.priority,"P4");
});
check("unknown issue falls back to other/low confidence",()=>{
  const c=classify("Something odd","The thing on my desk is blinking",1);
  assert.strictEqual(c.intent,"other");assert.ok(c.confidence<0.3);
});
check("SLA risk escalates with age",()=>{
  const now=Date.now();
  assert.strictEqual(slaRisk("P3",now-1*3600000,now).risk,"low");
  assert.strictEqual(slaRisk("P3",now-20*3600000,now).risk,"high");
  assert.strictEqual(slaRisk("P1",now-5*3600000,now).risk,"breached");
});
check("security ticket escalates to Security Team with KB + safe draft",()=>{
  const t=triage({id:"INC-1",subject:"Phishing",description:"clicked a link in suspicious email",
    requester:"Sara Thomas",channel:"email",affectedUsers:1,createdAt:Date.now(),thread:[]});
  assert.strictEqual(t.status,"Escalated");
  assert.strictEqual(t.escalation.targetTeam,"Security Team");
  assert.ok(t.kb.title.includes("phishing"));
  assert.ok(t.draft.includes("never share the password"));
});
check("seed tickets + metrics are consistent",()=>{
  const tickets=seedTickets(Date.now());assert.strictEqual(tickets.length,8);
  const m=metrics(tickets);assert.strictEqual(m.total,8);assert.ok(m.p1p2>=2);assert.ok(m.escalated>=2);
  tickets.forEach(t=>{assert.ok(t.classification&&t.kb&&t.draft);});
});
check("escalation reasons for repeat issue",()=>{
  const cls=classify("VPN down again","still not working, third time",1);
  const e=escalation({subject:"VPN",description:"still not working third time",affectedUsers:1},cls);
  assert.strictEqual(e.escalate,true);
});
console.log("\n"+passed+" tests passed");

const {INTEGRATIONS,externalIdFor,aiTags,syncPayload,webhookEvent}=require("../app.js");
check("integrations cover ServiceNow/Zendesk/Jira/Freshdesk/ConnectWise",()=>{
  assert.deepStrictEqual(Object.keys(INTEGRATIONS).sort(),
    ["connectwise","freshdesk","jira","servicenow","zendesk"]);
});
check("external IDs are system-shaped",()=>{
  const t={id:"INC-1042"};
  assert.strictEqual(externalIdFor("servicenow",t),"INC0001042");
  assert.strictEqual(externalIdFor("zendesk",t),"#49042");
  assert.strictEqual(externalIdFor("jira",t),"IT-1042");
  assert.ok(externalIdFor("freshdesk",t).startsWith("#FD-"));
  assert.ok(externalIdFor("connectwise",t).startsWith("#CW-"));
});
check("sync payload maps priority/status/tags per system",()=>{
  const t=triage({id:"INC-1041",subject:"Phishing",description:"clicked a link in suspicious email",
    requester:"Sara Thomas",channel:"email",affectedUsers:1,createdAt:Date.now(),thread:[],
    sourceSystem:"servicenow",externalId:"INC0001041"});
  const sn=syncPayload(t,"servicenow","push_ai_triage");
  assert.strictEqual(sn.priority,"2 - High");assert.strictEqual(sn.assignment_group,"Security Team");
  assert.ok(sn.internal_note.includes("[ResolveAI]"));assert.ok(sn.tags.includes("escalate"));
  const zd=syncPayload(t,"zendesk","push_tags_priority");
  assert.strictEqual(zd.priority,"high");assert.ok(aiTags(t).includes("security_incident"));
  const asg=syncPayload(t,"jira","push_assignment");
  assert.strictEqual(asg.status,"In Progress");
});
check("webhook simulator produces triageable ticket event",()=>{
  const ev=webhookEvent("zendesk","ticket.created",0);
  assert.strictEqual(ev.event,"ticket.created");assert.strictEqual(ev.system,"Zendesk");
  assert.ok(ev.external_id.startsWith("#"));assert.ok(ev.ticket.subject.length>5);
  const t=triage({id:"INC-2000",...ev.ticket,createdAt:Date.now(),thread:[]});
  assert.ok(t.classification.priority);
});
check("seed tickets carry source system + external ID",()=>{
  const tickets=seedTickets(Date.now());
  const sourced=tickets.filter(t=>t.sourceSystem);
  assert.ok(sourced.length>=5);
  sourced.forEach(t=>assert.ok(t.externalId&&INTEGRATIONS[t.sourceSystem]));
});
console.log("\n"+passed+" tests passed (incl. integrations)");

const {L2_ENGINEERS,L2_STATUSES,RUNBOOKS,runbookFor,escalationPackage,escalateToL2,l2Sla,
  GUIDED_FLOWS,AI_RESOLUTION_TARGET,autoResolutionEligible,startGuidedSession,guidedReply}=require("../app.js");
check("runbooks cover AD/M365/network/VPN/endpoint/security",()=>{
  assert.strictEqual(runbookFor("password_reset").domain,"AD / Identity");
  assert.strictEqual(runbookFor("email_outlook").domain,"Microsoft 365");
  assert.strictEqual(runbookFor("network_connectivity").domain,"Network");
  assert.strictEqual(runbookFor("vpn_connectivity").domain,"VPN");
  assert.strictEqual(runbookFor("slow_pc").domain,"Endpoint");
  assert.strictEqual(runbookFor("security_incident").domain,"Security");
  Object.values(RUNBOOKS).forEach(r=>assert.ok(r.steps.length>=4));
});
check("escalateToL2 assigns engineer, checklist, package, L2 SLA",()=>{
  const t=triage({id:"INC-3001",subject:"No internet entire office urgent",
    description:"Network down, all users, nobody can work",requester:"Arun Kumar",
    channel:"phone",affectedUsers:25,createdAt:Date.now()-3600000,thread:[]});
  assert.strictEqual(t.tier,"L2");assert.ok(t.l2);assert.ok(t.l2.assignee);
  assert.ok(L2_ENGINEERS.some(e=>e.name===t.l2.assignee));
  assert.strictEqual(t.l2.status,"Investigating");
  assert.ok(t.l2.checklist.length>=4);
  const pkg=escalationPackage(t);
  assert.ok(pkg.summary.includes("INC-3001"));assert.ok(pkg.stepsTried.length>=1);
  assert.ok(pkg.logs.length>=1);assert.ok(pkg.impact.includes("25"));
  assert.ok(pkg.requestedAction.includes("L2"));
  const sl=l2Sla(t);assert.strictEqual(sl.resolutionH,4);assert.ok(sl.remainingH<4);
});
check("manual escalation of L1 ticket creates L2 workspace",()=>{
  const t=triage({id:"INC-3002",subject:"Laptop is slow",description:"laptop is slow and freezing",
    requester:"Kavya Reddy",channel:"chat",affectedUsers:1,createdAt:Date.now(),thread:[]});
  escalateToL2(t);
  assert.strictEqual(t.tier,"L2");assert.strictEqual(t.status,"Escalated");
  assert.ok(t.escalationPackage);assert.ok(L2_STATUSES.includes(t.l2.status));
});
check("seed queue spans L1/L2 with AI-resolved example + metrics",()=>{
  const tickets=seedTickets(Date.now());
  assert.ok(tickets.some(t=>t.tier==="L2"&&t.l2));
  assert.ok(tickets.some(t=>t.tier==="L1"));
  assert.ok(tickets.some(t=>t.resolvedBy==="AI"));
  const m=metrics(tickets);
  assert.ok(m.l1Deflection>0&&m.l1Deflection<100);
  assert.ok(m.l2Total>=3);assert.ok(m.aiResolved>=1);
  assert.strictEqual(m.aiTarget,AI_RESOLUTION_TARGET);
  assert.ok(m.aiResolutionRate>0);
});
check("L2 push-back payloads map status/assignee for ServiceNow + Zendesk",()=>{
  const t=triage({id:"INC-3003",subject:"Phishing",description:"clicked a link in suspicious email",
    requester:"Sara Thomas",channel:"email",affectedUsers:1,createdAt:Date.now(),thread:[],
    sourceSystem:"servicenow",externalId:"INC0003003"});
  t.l2.status="Root cause identified";t.l2.rootCause="Credential harvest page";
  const pkg=syncPayload(t,"servicenow","push_escalation_package");
  assert.ok(pkg.internal_note.includes("escalation package"));
  assert.ok(pkg.internal_note.includes("Steps tried"));
  assert.strictEqual(pkg.assigned_to,t.l2.assignee);
  const upd=syncPayload(t,"zendesk","push_l2_update");
  assert.strictEqual(upd.status,"open");
  assert.ok(upd.internal_note.includes("Root cause identified"));
  assert.ok(upd.internal_note.includes("Credential harvest"));
  assert.ok(aiTags(t).includes("l2"));
});
check("AI auto-resolution gate: low-risk yes, security/P1/low-confidence no",()=>{
  const vpn=triage({id:"INC-4001",subject:"VPN keeps disconnecting",
    description:"VPN drops every few minutes, I am blocked",requester:"Priya Sharma",
    channel:"whatsapp",affectedUsers:1,createdAt:Date.now(),thread:[]});
  assert.strictEqual(autoResolutionEligible(vpn).eligible,true);
  const phish=triage({id:"INC-4002",subject:"Phishing",description:"clicked a link in suspicious email",
    requester:"Sara Thomas",channel:"email",affectedUsers:1,createdAt:Date.now(),thread:[]});
  assert.strictEqual(autoResolutionEligible(phish).eligible,false);
  const outage=triage({id:"INC-4003",subject:"No internet entire office urgent",
    description:"Network down all users nobody can work",requester:"Arun Kumar",
    channel:"phone",affectedUsers:25,createdAt:Date.now(),thread:[]});
  assert.strictEqual(autoResolutionEligible(outage).eligible,false);
  const vague=triage({id:"INC-4004",subject:"Something odd",description:"thing is blinking",
    requester:"Jo",channel:"chat",affectedUsers:1,createdAt:Date.now(),thread:[]});
  assert.strictEqual(autoResolutionEligible(vague).eligible,false);
});
check("guided flow walks step-by-step and AI-resolves on yes",()=>{
  const t=triage({id:"INC-4005",subject:"VPN keeps disconnecting",
    description:"VPN drops, I am blocked from shared drives",requester:"Priya Sharma",
    channel:"whatsapp",affectedUsers:1,createdAt:Date.now(),thread:[]});
  const opener=startGuidedSession(t);
  assert.ok(opener.includes("Priya"));assert.ok(opener.includes("?"));
  assert.strictEqual(t.status,"AI resolving");
  const step1=guidedReply(t,"Yes, internet works without VPN");
  assert.strictEqual(step1.action,"continue");assert.ok(step1.message.includes("?"));
  const done=guidedReply(t,"Yes, that worked");
  assert.strictEqual(done.action,"resolved");
  assert.strictEqual(t.status,"Resolved");assert.strictEqual(t.resolvedBy,"AI");
  assert.ok(t.aiSession.answers.length===2);
});
check("guided flow exhausts steps then hands to human/L2 with context",()=>{
  const t=triage({id:"INC-4006",subject:"Outlook not receiving email",
    description:"Outlook disconnected, not receiving mail",requester:"Divya Nair",
    channel:"email",affectedUsers:1,createdAt:Date.now(),thread:[]});
  startGuidedSession(t);
  let res=guidedReply(t,"Yes webmail works");
  for(let i=0;i<GUIDED_FLOWS.email_outlook.steps.length;i++)
    res=guidedReply(t,"Still not working");
  assert.ok(["handoff_l1","handoff_l2"].includes(res.action));
  assert.ok(res.message.includes("won't have to repeat")||res.message.includes("full summary"));
  assert.notStrictEqual(t.status,"Resolved");
});
check("password flow never asks for password",()=>{
  const t=triage({id:"INC-4007",subject:"Locked out forgot password",
    description:"forgot password, account locked out, login failed",requester:"Rohan Mehta",
    channel:"whatsapp",affectedUsers:1,createdAt:Date.now(),thread:[]});
  const all=startGuidedSession(t)+guidedReply(t,"account locked").message;
  assert.ok(all.toLowerCase().includes("never ask for your password"));
  assert.ok(!/tell me your password|share your password with me/i.test(all));
});
console.log("\n"+passed+" tests passed (incl. L2 + AI auto-resolution)");
