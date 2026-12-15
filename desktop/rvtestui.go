package main

// rvtestui.go is the browser half of the "Test" button beside every
// rendezvous form; POST /api/rendezvous-test runs the test (on the node for
// the container panel, in the app for the desktop one). Pages built in Go
// inline rendezvousTestJS; the static dashboard loads it from
// /static/rvtest.js. Identical in the container and desktop panels.

import "net/http"

const rendezvousTestJS = `
// rvTest runs the rendezvous test for each address in servers (one result
// line per address) with sign = {kind,user,pass,token,use_saved}.
// endpoint defaults to /api/rendezvous-test.
async function rvTest(btn, out, servers, sign, endpoint){
  servers = servers.map(s => s.trim()).filter(Boolean);
  out.replaceChildren();
  if(!servers.length){
    rvTestLine(out, "error", "", "Enter the server's address first, for example https://rv.example.com.");
    return;
  }
  const label = btn.textContent;
  btn.disabled = true; btn.textContent = "Testing…";
  try{
    for(const s of servers){
      const line = rvTestLine(out, "busy", servers.length > 1 ? s : "", "Testing…");
      let res;
      try{
        const r = await fetch(endpoint || "/api/rendezvous-test", {method:"POST",
          headers:{"Content-Type":"application/json","X-Requested-With":"overlay-admin"},
          body:JSON.stringify({...sign, server:s})});
        if(r.ok){
          res = await r.json();
        } else {
          let why = (await r.text()).trim();
          try{ why = JSON.parse(why).error || why; }catch(e){}
          res = {level:"error", message: r.status === 401
            ? "Your session has expired: sign in again, then test."
            : "The test couldn't run: " + (why || "HTTP " + r.status) + "."};
        }
      }catch(e){
        res = {level:"error", message:"The test couldn't run: " + e.message};
      }
      rvTestFill(line, res.level, servers.length > 1 ? s : "",
                 res.message + (res.ok && res.ms ? " (" + res.ms + " ms)" : ""));
    }
  } finally { btn.disabled = false; btn.textContent = label; }
}
function rvTestLine(out, level, server, text){
  const line = document.createElement("div");
  line.className = "rvtest-line";
  line.style.cssText = "display:flex;gap:8px;align-items:baseline;font-size:13px;line-height:1.45;margin:6px 0 0";
  out.appendChild(line);
  rvTestFill(line, level, server, text);
  return line;
}
function rvTestFill(line, level, server, text){
  const icon = {ok:"✓", warn:"!", error:"✕", busy:"…"}[level] || "•";
  const color = {ok:"#38c172", warn:"#e6b400", error:"#e3342f"}[level] || "inherit";
  const i = document.createElement("b");
  i.textContent = icon; i.style.color = color; i.setAttribute("aria-hidden", "true");
  const t = document.createElement("span");
  if(server){
    const s = document.createElement("code");
    s.textContent = server + " "; s.style.cssText = "font-size:12px;opacity:.8";
    t.appendChild(s);
  }
  t.appendChild(document.createTextNode(text));
  if(level !== "busy") t.setAttribute("role", "status");
  line.replaceChildren(i, t);
}
// rvTestWatch keeps btn disabled while the address box (input or textarea)
// is empty, and clears out when the fields change, so a result never sits
// beside values it didn't test.
function rvTestWatch(btn, out, addr, others){
  const sync = () => { btn.disabled = addr.value.trim() === "";
    btn.title = btn.disabled ? "Enter the server's address to test it" : ""; };
  addr.addEventListener("input", () => { sync(); out.replaceChildren(); });
  for(const el of others || []) if(el) el.addEventListener(el.tagName === "SELECT" ? "change" : "input", () => out.replaceChildren());
  sync();
  return sync;
}
`

func serveRendezvousTestJS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write([]byte(rendezvousTestJS))
}
