"""Exact factual target vocabulary for MP SIEM 28.0 normalization.

Source: official pages 1084849419 (enums), 1084831115 (source category),
737430539 (mandatory fields/importance), 2203906443 (event field types),
1084763531 (event category hierarchy). No vendor descriptions or inferred
category relations. Only hierarchy rows explicitly containing all 3 columns
in the inspected documentation are supported; merged continuation cells are
not guessed. No correlation, enrichment, automatic/system fields. The supplied 28.0.904
target taxonomy resolves the documentation typo in Host-based firewall;
keep undocumented/internal object values outside this supported subset.
"""
ENUMS={
    "action":frozenset(["access","alert","allow","apply","assign","backup","bind","call","check","clean","close","configure","connect","copy","create","decrypt","deelevate","deescalate","deliver","deny","detect","disable","disconnect","down","download","elevate","enable","encrypt","escalate","exclude","execute","export","extract","grant","import","include","info","initiate","inject","install","leak","lock","login","logout","modify","move","open","print","protect","quarantine","read","receive","reject","remove","rename","request","reset","restart","restore","revoke","rollback","scan","search","send","start","state","stop","sync","terminate","truncate","unassign","unbind","uninstall","unlock","up","update","upgrade","upload","validate","view"]),
    "object":frozenset(["account","alert","application","arp_table","attack","certificate","check","client","cmdlet","command","compliance","computer","configuration","connection","database","db_object","device","ds_object","file","file_object","flow","handle","host","infected_object","interface","ip_address","link","log","logging","mailbox","malware","message","mode","module","network","node","package","packet","policy","port","process","profile","reg_object","report","request","resource","rule","scan","service","session","socket","system","table","task","thread","transaction","translation","trust","tunnel","update","user_group","virtual_key","virtual_machine","volume","vulnerability"]),
    "status":frozenset(["failure","success","ongoing"]),
    "subject":frozenset(["account","application","host","process","rule","service","system"]),
    "event_src.category":frozenset(["AAA","Anti-virus","Apple operating system","Application security","Application server","Backup server","Browser","Certification authority","CI/CA","Cloud storage","CMS","Configuration management","Container","Control server","CRM","Crypto security tool","Database server","DHCP server","Directory service","DLP","DNS server","DPI","Edge transport server","Endpoint","File archiver","File service","Firewall","FTP/SMB software","Gateway","Honeypot","Honeypot type","Host security","Host-based firewall","Hypervisor","IDS/IPS","Infrastructure monitoring","Inventory system","Key storage","Load balancer","Log management software","Mail server","Messaging software","Mobile","Mobile operating system","NAT","Network analyzer","Network device","Network monitoring system","Network operating system","Network security","Network traffic analysis","Office software","Operating system","Other","Other user software","Other web software","PAM","Pentest scanner","Phone server","Physical security","PKI","PLC","Programming software","Proxy server","Real-time operating system","Router","Sandbox","SCADA","Security management","Server management","SIEM","Software supply chain","Storage device","Switch","Telecom","Terminal","Terminal services","Tracker","Unix operating system","Update storage","Virtualization","Virtualization manager","Voice over IP","VPN","VPN client","VPN server","Vulnerability scanner","Web application","Web control panel","Web security","Web server","Webinar software","Windows","Wireless"]),
    "importance":frozenset(["info","low","medium","high","critical"]),
}
CATEGORY_TRIPLES=frozenset((
    ("Access","Authentication","Default Credentials"),
    ("Accounting","Network Accounting","Address Translation"),
    ("Anomaly","Network Anomaly","Detection"),
    ("Asset & Asset Group Management","Asset Group Management","Activation"),
    ("Attacks & Recon","Attack","Bruteforce"),
    ("Business Continuity","Backup/Restore","Backup Jobs"),
    ("Compliance","Policy Violation","Application Policy Violation"),
    ("Configuration Management","Network Configuration","Access Rule Modification"),
    ("Hardware Management","CPU Management","CPU Detection"),
    ("Incident Management","Incident","Creation"),
    ("Information Management","Data Loss","Accidental"),
    ("Monitoring","Errors","Application"),
    ("Network Interaction","Network Interaction","Application"),
    ("Software Management","Operating System Management","Deletion"),
    ("Vulnerability Management","Vulnerability","Knowledge Base Updates"),
))
STRINGS=frozenset(("src.fqdn","src.hostname","dst.fqdn","dst.hostname","event_src.fqdn","event_src.hostname",
    "event_src.id","event_src.rule","event_src.subsys","subject.id","subject.name","subject.account.id","subject.account.name",
    "subject.account.domain","subject.process.name","subject.process.id","object.id","object.name","object.path","object.fullpath",
    "object.account.id","object.account.name","object.account.domain","object.application.name","object.process.name","object.process.id",
    "category.generic","category.high","category.low"))
NUMERIC_TYPES={"count.bytes":"bytes","count.bytes_in":"bytes","count.bytes_out":"bytes","count.packets":"count"}
