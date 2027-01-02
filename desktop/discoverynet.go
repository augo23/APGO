package main

// discoverynet.go: "Discovery for every node" -- the network-wide trackers /
// DHT / rendezvous switches on the network settings page.
//
// It edits ONLY the discovery fields of the network-wide node-config record
// (pubkey ""), and carries every other field of that record over unchanged, so
// setting discovery for the whole network does not also reset the network-wide
// relay, exit and proxy settings. (The per-node sheet's "Every node" scope
// signs everything the sheet shows, which is the wrong tool for this.)
//
// Each switch is three-way: on, off, or "each device decides" (the field is
// left out of the record, so each device's own setting applies). The third
// option matters: "DHT off for everyone" would also break a node that needs
// the DHT for its own job, such as a public relay configured by its env.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// netDiscovery is the page's view of the network-wide discovery switches.
// Tri-states are "on", "off" or "" (each device decides).
type netDiscovery struct {
	Trackers       string `json:"trackers"`
	DHT            string `json:"dht"`
	RendezvousOn   string `json:"rendezvous_on"`
	Rendezvous     string `json:"rendezvous"`      // "" = each device's own server
	RendezvousAuth string `json:"rendezvous_auth"` // "" = each device's own credential
}

func triFrom(p *bool) string {
	switch {
	case p == nil:
		return ""
	case *p:
		return "on"
	default:
		return "off"
	}
}

func triTo(s string) (*bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return nil, nil
	case "on":
		v := true
		return &v, nil
	case "off":
		v := false
		return &v, nil
	}
	return nil, fmt.Errorf("%q is not on, off or blank", s)
}

func netDiscoveryOf(c SignedNodeConfig) netDiscovery {
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return strings.TrimSpace(*p)
	}
	return netDiscovery{
		Trackers: triFrom(c.TrackersOn), DHT: triFrom(c.DHT), RendezvousOn: triFrom(c.RendezvousOn),
		Rendezvous: str(c.Rendezvous), RendezvousAuth: str(c.RendezvousAuth),
	}
}

// withNetDiscovery returns prev with its discovery fields replaced by d and
// every other field untouched, or why d cannot be signed.
func withNetDiscovery(prev SignedNodeConfig, d netDiscovery) (SignedNodeConfig, error) {
	c := prev
	c.PubKey = ""
	var err error
	if c.TrackersOn, err = triTo(d.Trackers); err != nil {
		return c, fmt.Errorf("trackers: %v", err)
	}
	if c.DHT, err = triTo(d.DHT); err != nil {
		return c, fmt.Errorf("dht: %v", err)
	}
	if c.RendezvousOn, err = triTo(d.RendezvousOn); err != nil {
		return c, fmt.Errorf("rendezvous: %v", err)
	}
	c.Rendezvous, c.RendezvousAuth = nil, nil
	if u := strings.TrimRight(strings.TrimSpace(d.Rendezvous), "/"); u != "" {
		if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			return c, fmt.Errorf("the rendezvous address must start with https:// (or http://)")
		}
		c.Rendezvous = &u
	}
	if a := strings.TrimSpace(d.RendezvousAuth); a != "" {
		c.RendezvousAuth = &a
	}
	if why := discoveryRuleError(c); why != "" {
		return c, fmt.Errorf("%s", why)
	}
	return c, nil
}

func storedNetworkRecord() (SignedNodeConfig, bool) {
	path := "/api/node-config-record?pubkey="
	code, b, err := ctlDo("GET", path, nil)
	if err != nil || code != http.StatusOK {
		return SignedNodeConfig{}, false
	}
	var c SignedNodeConfig
	if json.Unmarshal(b, &c) != nil || c.PubKey != "" {
		return SignedNodeConfig{}, false
	}
	return c, true
}

// handleDiscoveryNetwork: GET the current network-wide switches (plus this
// node's own, as a starting point when there is no network-wide record yet);
// POST {trackers, dht, rendezvous_on, rendezvous, rendezvous_auth, password}.
func handleDiscoveryNetwork(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		prev, has := storedNetworkRecord()
		out := map[string]any{"has_record": has, "network": netDiscoveryOf(prev)}
		path := "/api/node-config"
		if code, b, err := ctlDo("GET", path, nil); err == nil && code == http.StatusOK {
			var self map[string]any
			if json.Unmarshal(b, &self) == nil {
				live, _ := self["live"].(map[string]any)
				disc, _ := live["discovery"].(map[string]any)
				out["this_node"] = map[string]any{
					"rendezvous_health": disc["rendezvous_health"],
					"trackers_on":       self["trackers_on"], "dht": self["dht"],
					"rendezvous_on": self["rendezvous_on"], "rendezvous": self["rendezvous"],
					"rendezvous_auth": self["rendezvous_auth"],
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "GET or POST only", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-Requested-With") == "" {
		http.Error(w, "missing X-Requested-With header", http.StatusBadRequest)
		return
	}
	var req struct {
		netDiscovery
		Password string `json:"password"`
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 16384))
	if json.Unmarshal(body, &req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !canSignAdmin() {
		http.Error(w, "No network admin key exists yet — create one first.", http.StatusBadRequest)
		return
	}
	if req.Password == "" && passwordNeeded(false) {
		http.Error(w, "admin password required", http.StatusUnauthorized)
		return
	}
	prev, _ := storedNetworkRecord()
	c, err := withNetDiscovery(prev, req.netDiscovery)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rec, err := signNodeConfig(req.Password, c)
	if err == errWrongPassword {
		http.Error(w, "incorrect admin password", http.StatusUnauthorized)
		return
	}
	if err != nil {
		http.Error(w, "signing failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	recBytes, _ := json.Marshal(rec)
	code, resp, err := ctlDo("POST", "/api/node-config", recBytes)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"client not running"}`))
		return
	}
	if code == 0 {
		code = http.StatusOK
	}
	w.WriteHeader(code)
	_, _ = w.Write(resp)
}

// netDiscoveryHTML / netDiscoveryJS are the "Discovery for every node" section
// of the network settings page (identical in the container and desktop panels).
const netDiscoveryHTML = `
  <h1>Discovery for every node</h1>
  <p class="sub">How every device on the network finds the others &mdash; public BitTorrent
  trackers, the BitTorrent DHT, and your own rendezvous server &mdash; set once for the whole
  network with the network admin password. Devices apply it within seconds of hearing it, and
  keep it across restarts. <b>Each device decides</b> leaves that switch to the device's own
  settings. At least one way to find peers always stays on.</p>
  <label for="nwTrackers">Public BitTorrent trackers</label>
  <select id="nwTrackers"><option value="">Each device decides</option><option value="on">On for every node</option><option value="off">Off for every node</option></select>
  <label for="nwDht">BitTorrent DHT</label>
  <select id="nwDht"><option value="">Each device decides</option><option value="on">On for every node</option><option value="off">Off for every node</option></select>
  <label for="nwRvOn">Rendezvous server</label>
  <select id="nwRvOn"><option value="">Each device decides</option><option value="on">On for every node</option><option value="off">Off for every node</option></select>
  <label for="nwRv">Rendezvous address (blank = each device's own)</label>
  <input id="nwRv" type="text" spellcheck="false" autocapitalize="off" placeholder="https://rv.example.com">
  <label for="nwRvKind">Rendezvous sign-in (blank boxes = each device's own)</label>
  <select id="nwRvKind"><option value="basic">Username and password</option><option value="token">Token</option></select>
  <div id="nwRvBasic">
    <label for="nwRvUser">Rendezvous username</label>
    <input id="nwRvUser" type="text" autocomplete="off" spellcheck="false" autocapitalize="off">
    <label for="nwRvPass">Rendezvous password</label>
    <input id="nwRvPass" type="password" autocomplete="new-password" spellcheck="false">
  </div>
  <div id="nwRvTokenRow" style="display:none">
    <label for="nwRvToken">Rendezvous token</label>
    <input id="nwRvToken" type="password" autocomplete="off" spellcheck="false">
  </div>
  <label style="display:flex;align-items:center;gap:8px;text-transform:none;letter-spacing:0;margin-top:6px">
    <input id="nwRvShow" type="checkbox" style="width:auto"> Show password / token
  </label>
  <button type="button" class="rvtest" id="nwRvTest" onclick="nwRvTestRun()">Test rendezvous server</button>
  <div id="nwRvTestOut" aria-live="polite"></div>
  <p id="nwNote" class="sub"></p>
  <button type="button" class="primary" onclick="applyNetDiscovery()">Apply to every node&hellip;</button>
  <p id="nwmsg" class="msg"></p>
`

const netDiscoveryJS = `
// "Discovery for every node". Each switch is on / off / each device decides.
function nwVal(id){ return document.getElementById(id).value; }
function nwGate(){
  const t=nwVal('nwTrackers'), d=nwVal('nwDht'), r=nwVal('nwRvOn');
  const url=document.getElementById('nwRv').value.trim()!=='';
  const note=document.getElementById('nwNote');
  // "Off" may not be picked for the last method that can still be on.
  const maybeT = t!=='off', maybeD = d!=='off', maybeR = r!=='off' && url;
  const n = (maybeT?1:0)+(maybeD?1:0)+(maybeR?1:0);
  document.querySelector('#nwTrackers option[value=off]').disabled = maybeT && n===1;
  document.querySelector('#nwDht option[value=off]').disabled = maybeD && n===1;
  document.querySelector('#nwRvOn option[value=off]').disabled = maybeR && n===1;
  if(t==='off' && d==='off' && !url){
    note.textContent='With trackers and the DHT off for every node, the rendezvous server is the only way '+
      'to find the network: enter its address (and credentials, if it needs them) above.';
    note.style.color='#e6b400';
  } else if(t==='off' && d==='off'){
    note.textContent='Every node will find the others only through '+document.getElementById('nwRv').value.trim()+
      '. It has to answer this node before the change is applied. Public relays and exits are then found only if they use that server too.';
    note.style.color='';
  } else { note.textContent=''; note.style.color=''; }
}
async function loadNetDiscovery(){
  const msg=document.getElementById('nwmsg');
  try{
    const r=await fetch('/api/discovery-network',{headers:{'X-Requested-With':'overlay-admin'}});
    if(!r.ok) return;
    const j=await r.json();
    const n=j.network||{}, self=j.this_node||{};
    document.getElementById('nwTrackers').value=n.trackers||'';
    document.getElementById('nwDht').value=n.dht||'';
    document.getElementById('nwRvOn').value=n.rendezvous_on||'';
    // With no network-wide address yet, offer THIS node's working server and
    // credential, so one Apply gives every device the same rendezvous.
    document.getElementById('nwRv').value=n.rendezvous||(!j.has_record&&self.rendezvous)||'';
    { const a=n.rendezvous_auth||(!j.has_record&&self.rendezvous_auth)||'', i=a.indexOf(':'), tok=a!==''&&i<0;
      document.getElementById('nwRvKind').value=tok?'token':'basic';
      document.getElementById('nwRvUser').value=i<0?'':a.slice(0,i);
      document.getElementById('nwRvPass').value=i<0?'':a.slice(i+1);
      document.getElementById('nwRvToken').value=tok?a:'';
      nwRvShowKind(); }
    const onoff=b=>b===false?'off':'on';
    msg.textContent=(j.has_record?'Showing the current network-wide setting. ':'No network-wide discovery setting yet. ')+
      'This node right now: trackers '+onoff(self.trackers_on)+', DHT '+(self.dht?'on':'off')+
      ', rendezvous '+(self.rendezvous_on===false?'off':(self.rendezvous?'on ('+self.rendezvous+')':'not configured'))+
      (self.rendezvous_health||[]).map(h=>h.state==='ok'?', which answers':h.state==='error'?', which does NOT work: '+h.problem:'').slice(0,1).join('')+'.';
    msg.style.color='';
  }catch(e){}
  nwGate();
  nwRvTestSync();
}
async function applyNetDiscovery(){
  const msg=document.getElementById('nwmsg');
  const kind=document.getElementById('nwRvKind').value;
  const u=document.getElementById('nwRvUser').value.trim(), pw=document.getElementById('nwRvPass').value,
        tk=document.getElementById('nwRvToken').value.trim();
  const bad = kind==='token' ? (tk.includes(':') ? 'A token can\'t contain ":" (it would be read as username:password).' : '')
            : (((u&&!pw)||(!u&&pw)) ? 'Enter both the username and the password, or choose Token.'
            : (u.includes(':') ? 'A username can\'t contain ":".' : ''));
  if(bad){ msg.textContent=bad; msg.style.color='#e3342f'; return; }
  const auth = kind==='token' ? tk : (u ? u+':'+pw : '');
  const body={trackers:nwVal('nwTrackers'), dht:nwVal('nwDht'), rendezvous_on:nwVal('nwRvOn'),
              rendezvous:document.getElementById('nwRv').value.trim(),
              rendezvous_auth:auth};
  const say=v=>v==='on'?'on':v==='off'?'off':'each device decides';
  const who='Every node — trackers: '+say(body.trackers)+'; DHT: '+say(body.dht)+'; rendezvous: '+say(body.rendezvous_on)+
            (body.rendezvous?' ('+body.rendezvous+')':'')+'.';
  const ok=await withAdminPassword({title:'Discovery for every node', who:who, ok:'Apply', working:'Signing + distributing…'},
    async (password)=>{
      const r=await fetch('/api/discovery-network',{method:'POST',
        headers:{'Content-Type':'application/json','X-Requested-With':'overlay-admin'},
        body:JSON.stringify({...body, password})});
      return r.ok?null:('Failed: '+(await r.text()).trim());
    });
  if(ok){
    msg.textContent='Sent to every node — each applies it within seconds. Devices on a build older than '+
      'this one ignore a setting whose rendezvous switch is set.';
    msg.style.color='#38c172';
  }
}
['nwTrackers','nwDht','nwRvOn'].forEach(id=>document.getElementById(id).addEventListener('change',nwGate));
document.getElementById('nwRv').addEventListener('input',nwGate);
document.getElementById('nwRvShow').addEventListener('change',e=>{
  for(const id of ['nwRvPass','nwRvToken']) document.getElementById(id).type=e.target.checked?'text':'password';});
function nwRvShowKind(){
  const tok=document.getElementById('nwRvKind').value==='token';
  document.getElementById('nwRvBasic').style.display=tok?'none':'';
  document.getElementById('nwRvTokenRow').style.display=tok?'':'none';
}
document.getElementById('nwRvKind').addEventListener('change',nwRvShowKind);
// "Test rendezvous server": the address and sign-in in the boxes, tested from
// this panel's node. Blank sign-in boxes test with no sign-in (each device's
// own credential isn't known here).
function nwRvTestRun(){
  rvTest(document.getElementById('nwRvTest'), document.getElementById('nwRvTestOut'),
    [document.getElementById('nwRv').value],
    {kind:nwVal('nwRvKind'), user:nwVal('nwRvUser'), pass:nwVal('nwRvPass'), token:nwVal('nwRvToken')});
}
const nwRvTestSync=rvTestWatch(document.getElementById('nwRvTest'), document.getElementById('nwRvTestOut'),
  document.getElementById('nwRv'), ['nwRvKind','nwRvUser','nwRvPass','nwRvToken'].map(id=>document.getElementById(id)));
loadNetDiscovery();
`
