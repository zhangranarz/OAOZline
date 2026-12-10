"use strict";

const $ = (id) => document.getElementById(id);

async function checkHealth() {
  const badge = $("status");
  try {
    const r = await fetch("/api/health");
    const j = await r.json();
    badge.textContent = "server v" + j.version;
    badge.className = "badge ok";
  } catch (e) {
    badge.textContent = "server offline";
    badge.className = "badge bad";
  }
}

async function run() {
  const btn = $("run");
  btn.disabled = true;
  try {
    const r = await fetch("/api/echo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: $("input").value }),
    });
    const j = await r.json();
    $("output").textContent = JSON.stringify(j, null, 2);
  } catch (e) {
    $("output").textContent = "Error: " + e.message;
  } finally {
    btn.disabled = false;
  }
}

$("run").addEventListener("click", run);
checkHealth();
