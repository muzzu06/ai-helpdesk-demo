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
