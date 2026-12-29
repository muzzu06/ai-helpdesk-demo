"""Render a dashboard preview image (PIL mock of the live UI)."""
from PIL import Image, ImageDraw, ImageFont

W, H = 1600, 1000
BG, PANEL, PANEL2, LINE = (11,18,32), (17,26,46), (22,34,60), (36,51,85)
TEXT, MUTED, ACCENT, GREEN, AMBER, RED = (232,238,252), (147,164,199), (79,124,255), (46,204,143), (255,176,32), (255,92,92)

def font(size, bold=False):
    for p in ["/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"]:
        try: return ImageFont.truetype(p, size)
        except Exception: pass
    return ImageFont.load_default()

img = Image.new("RGB", (W, H), BG); d = ImageDraw.Draw(img)
def box(x,y,w,h,fill=PANEL,r=14,outline=LINE): d.rounded_rectangle([x,y,x+w,y+h],r,fill=fill,outline=outline)
def txt(x,y,s,size=16,color=TEXT,bold=False): d.text((x,y),s,font=font(size,bold),fill=color)

# header
box(28,24,52,52,ACCENT,13); txt(45,36,"R",30,(255,255,255),True)
txt(96,26,"ResolveAI Helpdesk",26,TEXT,True)
txt(96,58,"AI-assisted L1 service desk · human approves every reply",15,MUTED)
box(1330,30,110,40,PANEL2,10); txt(1352,41,"Reset demo",14)
box(1452,30,120,40,ACCENT,10); txt(1468,41,"+ New ticket",14,(255,255,255),True)

# metrics
for i,(v,l) in enumerate([("8","OPEN TICKETS"),("3","P1 / P2 OPEN"),("2","ESCALATED"),("1","SLA AT RISK"),("0","RESOLVED"),("88%","AI TRIAGE CONF.")] ):
    x=28+i*260; box(x,100,244,84); txt(x+18,112,v,30,TEXT,True); txt(x+18,152,l,12,MUTED)

# queue
box(28,204,380,760); txt(48,222,"Ticket queue",18,TEXT,True)
box(48,256,340,38,(13,22,40),10); txt(62,266,"Search tickets, users, keywords…",13,MUTED)
tickets=[("P1",RED,"No internet for the entire office floor","INC-1042 · Arun Kumar · Phone","SLA 3.4h left",AMBER),
("P2",AMBER,"Suspicious email — I clicked a link","INC-1041 · Sara Thomas · Email","SLA 6.8h left",GREEN),
("P3",ACCENT,"VPN keeps disconnecting at home","INC-1040 · Priya Sharma · WhatsApp","SLA 22h left",GREEN),
("P3",ACCENT,"Locked out — forgot password","INC-1039 · Rohan Mehta · WhatsApp","SLA 21h left",GREEN),
("P3",ACCENT,"Outlook not receiving email","INC-1038 · Divya Nair · Email","SLA 19h left",GREEN),
("P4",MUTED,"Software install request next week","INC-1035 · Vikram Rao · Email","SLA 42h left",GREEN)]
y=312
for p,c,title,sub,sla,sc in tickets:
    box(48,y,340,92,PANEL2,12,ACCENT if p=="P1" else LINE)
    box(62,y+12,34,20,(60,25,35) if p=="P1" else PANEL,6); txt(68,y+14,p,12,c,True)
    txt(300,y+14,sla,12,sc,True); txt(62,y+40,title,15,TEXT,True); txt(62,y+64,sub,12,MUTED); y+=104

# detail
box(428,204,700,760)
txt(452,222,"No internet for the entire office floor — urgent",21,TEXT,True)
txt(452,254,"INC-1042 · Arun Kumar · 25 users affected · Phone",14,MUTED)
box(452,292,652,168,(24,42,82),12,(47,74,138)); txt(472,306,"AI triage  (rule-based, auditable)",16,TEXT,True)
for i,(l,v) in enumerate([("INTENT","Network outage"),("CATEGORY","Network"),("IMPACT x URGENCY","high x high -> P1"),("CONFIDENCE","92%")]):
    x=472+(i%2)*330; yy=340+(i//2)*58; txt(x,yy,l,11,MUTED); txt(x,yy+18,v,16,TEXT,True)
box(452,476,652,64,(61,26,36),12,(122,43,61))
txt(472,488,"Escalation recommended -> Network (L2)",15,(255,160,170),True)
txt(472,512,"P1 priority · 25 users affected — likely infrastructure",13,MUTED)
box(452,556,652,150,(13,43,33),12,(31,107,77)); txt(472,570,"KB-106 · No internet / network down",15,(126,232,189),True)
for i,s in enumerate(["1. Confirm scope: one device, one floor, or whole site?","2. Check switch/AP status and recent changes.","3. Test wired vs Wi-Fi; check DHCP/DNS.","4. Escalate to Network L2 for site-wide impact."]):
    txt(472,598+i*26,s,14,(215,245,232))
box(452,726,652,120,(13,22,40),12); txt(472,738,"AI DRAFT REPLY — EDIT, THEN APPROVE & SEND",11,MUTED)
txt(472,762,"Hi Arun, thanks for contacting IT Support. Logged as INC-1042 (P1).",14)
txt(472,786,"Please confirm switch/AP lights on your floor; Network L2 is engaged.",14)
box(452,866,250,44,ACCENT,10); txt(478,878,"Approve & send via Phone",14,(255,255,255),True)
box(716,866,130,44,PANEL2,10); txt(748,878,"Escalate",14)
box(860,866,160,44,(18,59,44),10); txt(884,878,"Mark resolved",14)

# chat
box(1148,204,424,760); txt(1172,222,"Customer intake",18,TEXT,True)
for i,(c,act) in enumerate([("WhatsApp",True),("Email",False),("Web chat",False)]):
    x=1172+i*128; box(x,256,118,38,(18,59,44) if act else PANEL2,9,GREEN if act else LINE); txt(x+16,266,c,13,TEXT,True)
box(1172,312,376,330,(10,20,36),12)
box(1188,330,300,64,(28,43,77),12); txt(1202,342,"Customer · WhatsApp",11,MUTED); txt(1202,362,"VPN keeps disconnecting, blocked",14)
box(1248,410,284,92,(18,59,44),12); txt(1262,422,"ResolveAI",11,MUTED)
txt(1262,442,"Ticket INC-1043 created · P3",14,TEXT,True); txt(1262,466,"VPN connectivity · SLA 24h",13)
box(1188,520,320,64,(28,43,77),12); txt(1202,532,"Customer · WhatsApp",11,MUTED); txt(1202,552,"Outlook not receiving email",14)
box(1172,662,376,120,(13,22,40),10); txt(1188,676,"Describe your IT issue…",14,MUTED)
box(1172,798,376,48,ACCENT,10); txt(1260,812,"Send & create ticket ->",15,(255,255,255),True)
txt(1172,862,"AI triages instantly. A human reviews",12,MUTED)
txt(1172,882,"before any reply. Never share passwords.",12,MUTED)

img.save("docs/demo.png"); print("saved docs/demo.png", img.size)
