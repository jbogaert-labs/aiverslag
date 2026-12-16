'use strict';
// Tweetalige app-pagina's (bevinding A6, 14/12/2026): de pagina's zijn in het Nederlands geschreven; spreekt de telefoon geen
// Nederlands, dan vertaalt dit script elke zichtbare tekst (ook later ingevulde) via vaste zinsdelen, langste eerst.
(function(){
const NL=(navigator.language||'').toLowerCase().startsWith('nl');
const P=[
['Ik heb de vingerafdruk vergeleken met 📱 App op mijn pc en ze is gelijk','I compared the fingerprint with 📱 App on my PC and it matches'],
['Vergelijk eerst de vingerafdruk van het certificaat met 📱 App op je pc en vink het vakje bij stap 2 aan.','First compare the certificate fingerprint with 📱 App on your PC and tick the box in step 2.'],
['. Is dit echt jouw AI-verslag? Kijk het adres en de vingerafdruk na en tik dan zelf op Koppelen.','. Is this really your AI-verslag? Check the address and the fingerprint, then tap Pair yourself.'],
[' (De link bevatte geen vingerafdruk: vergelijk ze met 📱 App op je pc.)',' (The link had no fingerprint: compare it with 📱 App on your PC.)'],
['Koppellink ontvangen voor ','Pairing link received for '],
['Koppellink ontvangen: certificaat controleren…','Pairing link received: checking certificate…'],
['Let op: deze app is al gekoppeld met ','Note: this app is already paired with '],
['. Wil je echt opnieuw koppelen','. Do you really want to pair again'],
['? Kijk het adres na en tik zelf op Koppelen.','? Check the address and tap Pair yourself.'],
['Vergelijk de vingerafdruk met die in 📱 App op je pc. Niet nodig als de server een publiek certificaat heeft of als je de CA al in Android installeerde.','Compare the fingerprint with the one in 📱 App on your PC. Not needed if the server has a public certificate.'],
['Klopt de vingerafdruk met 📱 App op je pc?','Does the fingerprint match 📱 App on your PC?'],
['Let op: geen CA-certificaat','Note: not a CA certificate'],['geldig tot','valid until'],
['✓ Klopt met de QR-code.','✓ Matches the QR code.'],['✕ Klopt NIET met de QR-code. Niet koppelen!','✕ Does NOT match the QR code. Do not pair!'],
['Certificaat klopt niet: niet gekoppeld.','Certificate does not match: not paired.'],
['Vul eerst het adres van je AI-verslag in (of scan de QR-code in 📱 App).','First enter the address of your AI-verslag (or scan the QR code in 📱 App).'],
['bezig met koppelen…','pairing…'],['✓ Gekoppeld als ','✓ Paired as '],
['OPNsense-beveiligingsverslag · app','OPNsense security report · app'],
['Alleen in de Android-app.','Only in the Android app.'],
['App ontkoppelen? Je krijgt dan geen meldingen meer.','Unpair the app? You will no longer get alerts.'],
['Je koppelde vroeger met http:// — dat blijft toegestaan tot je het hier uitzet. Liever: https.','You paired with http:// before — that stays allowed until you turn it off here. Prefer https.'],
['http staat uit: de app maakt geen onversleutelde verbinding meer (koppel opnieuw met https).','http is off: the app no longer makes unencrypted connections (pair again with https).'],
['http toegestaan (alleen op je eigen netwerk).','http allowed (only on your own network).'],
['Onversleuteld: alleen op je eigen netwerk.','Unencrypted: only on your own network.'],
['http zonder versleuteling toestaan (alleen op je eigen netwerk; liever https)','allow unencrypted http (only on your own network; prefer https)'],
['Testalarm verstuurd: binnen enkele seconden alarm (zet nu je scherm uit om te testen).','Test alarm sent: alarm within seconds (turn your screen off now to test).'],
['Testalarm verstuurd: zonder "Meteen melden" komt het bij de volgende peiling (tot 15 min).','Test alarm sent: without "Instant alerts" it arrives at the next check (up to 15 min).'],
['de server kent Meteen melden nog niet','the server does not support Instant alerts yet'],
['uit (alleen de 15-minutenpeiling)','off (only the 15-minute check)'],
['Meteen melden staat aan.','Instant alerts are on.'],['Meteen melden staat uit.','Instant alerts are off.'],
['Meteen melden (open verbinding met het verslag)','Instant alerts (open connection to the report)'],
['uit — tik Meldingsinstellingen','off — tap Notification settings'],['versleuteld (Android Keystore)','encrypted (Android Keystore)'],
['in de app-instellingen','in the app settings'],['beperkt — tik "Batterij: geen beperkingen"','restricted — tap "Battery: unrestricted"'],
['niet toegestaan — tik "Volledig scherm toestaan"','not allowed — tap "Allow full screen"'],
['Aan = een stille, vaste melding "AI-verslag luistert" en een open verbinding met het verslag zelf (geen Google, geen extern account). Een alarm komt dan binnen enkele seconden binnen, ook met het scherm uit.','On = a silent permanent notification "AI-verslag is listening" and an open connection to the report itself (no Google, no external account). An alarm then arrives within seconds, even with the screen off.'],
['Redmi/HyperOS: zet bij de app ','Redmi/HyperOS: in the app settings turn on '],[' aan en ',' and '],
[', anders sluit HyperOS de verbinding toch af.',', otherwise HyperOS still closes the connection.'],
['Test daarna met het scherm uit: het testalarm moet binnen 10 s binnenkomen (scherm aan, alarmgeluid, knoppen ✓ Gezien en 🧪).','Then test with the screen off: the test alarm must arrive within 10 s (screen on, alarm sound, buttons ✓ Seen and 🧪).'],
['Met "Meteen melden" komt een noodmelding meteen binnen; de app vraagt daarnaast elke ~15 minuten nieuwe noodmeldingen op (vangnet, ook als de verbinding wegvalt).','With "Instant alerts" an emergency alert arrives immediately; the app also checks for new emergency alerts every ~15 minutes (safety net, also when the connection drops).'],
['Je krijgt alleen wat in 🔔 Meldingen als nood is ingesteld, met alarmgeluid en knoppen (✓ Gezien · 🚧 Quarantaine · 🔓 Vrijgeven). De webpush in de browser blijft zoals hij is.','You only get what is set as emergency in 🔔 Notifications, with alarm sound and buttons (✓ Seen · 🚧 Quarantine · 🔓 Release). Web push in the browser stays as it is.'],
['Buiten je netwerk: alleen via VPN (bv. WireGuard). Na 3 uur zonder contact krijg je 1 melding. Zonder netwerk opent de app met de laatste stand.','Outside your network: only via VPN (e.g. WireGuard). After 3 hours without contact you get 1 notification. Without network the app opens with the last state.'],
['Open in het AI-verslag op je pc: ','Open in the AI-verslag on your PC: '],['Android-app koppelen','Pair Android app'],
['Scan de QR-code met de camera van deze telefoon: de app vult alles zelf in en controleert het certificaat.','Scan the QR code with this phone\'s camera: the app fills in everything and checks the certificate.'],
['Koppelcode of koppellink (uit 📱 App, 15 min geldig)','Pairing code or pairing link (from 📱 App, valid 15 min)'],
['Adres van het AI-verslag','Address of the AI-verslag'],['code of https://…/app/login?code=…','code or https://…/app/login?code=…'],
['https://192.168.1.10 of https://aiverslag.lan','https://192.168.1.10 or https://aiverslag.lan'],
['Hoe werken de meldingen?','How do the alerts work?'],['Alarm op volledig scherm','Full-screen alarm'],
['Batterij: geen beperkingen','Battery: unrestricted'],['geen beperkingen','unrestricted'],['verbinding verbroken','connection closed'],['proxy vraagt login','proxy asks for login'],['geen event-stream (proxy?)','no event stream (proxy?)'],['geen hartslag van de server','no heartbeat from the server'],['certificaat niet vertrouwd','certificate not trusted'],['gebeurtenis te groot','event too large'],['geweigerd ','refused '],['beperkt','restricted'],['Volledig scherm toestaan','Allow full screen'],
['Testalarm via de server','Test alarm via the server'],['testalarm aanvragen…','requesting test alarm…'],
['Server niet bereikbaar (','Server unreachable ('],['). Zit je op je eigen netwerk (of VPN)?','). Are you on your own network (or VPN)?'],
['AI-verslag — laatste stand','AI-verslag — last state'],['geen verbinding met de server','no connection to the server'],
['nog geen stand bewaard','no state saved yet'],['stand van ','state of '],['Geen noodmeldingen bewaard.','No emergency alerts saved.'],
['Laatste noodmeldingen','Latest emergency alerts'],['Opnieuw verbinden','Reconnect'],['Open incidenten','Open incidents'],
['Ophalen van de server','Fetch from server'],['Bestand kiezen…','Choose file…'],['Certificaat (eigen CA)','Certificate (own CA)'],
['Opnieuw instellen','Set up again'],['Opnieuw proberen','Try again'],['Open het verslag','Open the report'],['Nu controleren','Check now'],
['Meldingsinstellingen','Notification settings'],['Testmelding verstuurd.','Test notification sent.'],['Testmelding','Test notification'],
['Batterijbeperking','Battery restriction'],['Open \'hoog\'-items','Open \'high\' items'],['CA-certificaat','CA certificate'],
['Toestelnaam','Device name'],['App-sleutel','App key'],['Verbinding','Connection'],['Gekoppeld','Paired'],['Ontkoppelen','Unpair'],
['Koppelen','Pair'],['Meteen melden','Instant alerts'],['Meldingen','Notifications'],['Instellingen','Settings'],['Overzicht','Overview'],
['Snelst','Fastest'],['toegestaan','allowed'],['controleren…','checking…'],['ophalen…','fetching…'],['starten…','starting…'],
['hartslag ',' heartbeat '],[' s geleden',' s ago'],['systeem / Android','system / Android'],
['🔴 kritiek','🔴 critical'],['🟠 verhoogd','🟠 elevated'],['🟡 waakzaam','🟡 watchful'],['🟢 normaal','🟢 normal'],['⚪ onbekend','⚪ unknown'],
['koppeling ongeldig','pairing invalid'],['http staat uit (zie ⚙)','http is off (see ⚙)'],['niet gekoppeld','not paired'],['gesloten','closed']
].sort((a,b)=>b[0].length-a[0].length);
function T(s){if(NL||!s)return s;for(const [a,b] of P)if(s.indexOf(a)>=0)s=s.split(a).join(b);return s;}
window.T=T;
if(NL)return;
document.documentElement.lang='en';
const bezig=new WeakSet();
function vertaal(n){
  if(n.nodeType===3){if(bezig.has(n))return;const v=T(n.nodeValue);if(v!==n.nodeValue){bezig.add(n);n.nodeValue=v;bezig.delete(n);}return;}
  if(n.nodeType!==1||n.tagName==='SCRIPT'||n.tagName==='STYLE')return;
  if(n.placeholder){const v=T(n.placeholder);if(v!==n.placeholder)n.placeholder=v;}
  n.childNodes.forEach(vertaal);
}
const start=()=>{vertaal(document.body);new MutationObserver(ms=>ms.forEach(m=>{if(m.type==='characterData')vertaal(m.target);else m.addedNodes.forEach(vertaal);}))
  .observe(document.body,{childList:true,subtree:true,characterData:true});};
if(document.body)start();else document.addEventListener('DOMContentLoaded',start);
})();
