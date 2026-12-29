const $ = (id) => document.getElementById(id);
const form = $("form");
const hints = {
  encrypt: "At least 8 characters. A forgotten password cannot be recovered.",
  decrypt: "Enter the password used to encrypt this file.",
  verify: "Optional. With the password, the check is cryptographic."
};
const action = () => form.elements.action.value;

function update() {
  const a = action();
  $("hint").textContent = hints[a];
  $("go").textContent = a[0].toUpperCase() + a.slice(1) + " file";
  $("password").required = a !== "verify";
  $("message").textContent = "";
}

function show(text, ok) {
  $("message").textContent = text;
  $("message").className = ok ? "ok" : "bad";
}

function download(blob, header) {
  const utf = header.match(/filename\*=UTF-8''([^;]+)/i);
  const plain = header.match(/filename="?([^";]+)"?/i);
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = utf ? decodeURIComponent(utf[1]) : plain ? plain[1] : "download";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

async function loadHistory() {
  const rows = await (await fetch("/api/history")).json();
  $("history").replaceChildren(...rows.map((r) => {
    const tr = document.createElement("tr");
    for (const value of [r.created_at, r.action, r.filename, r.status]) {
      tr.insertCell().textContent = value;
    }
    return tr;
  }));
}

form.addEventListener("change", (e) => { if (e.target.name === "action") update(); });
form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const a = action();
  $("go").disabled = true;
  show("Working…", true);
  try {
    const res = await fetch("/api/" + a, {
      method: "POST",
      headers: { "X-Requested-With": "SecureVault" },
      body: new FormData(form)
    });
    if (!res.ok) {
      show((await res.json()).error, false);
    } else if (a === "verify") {
      const result = await res.json();
      show(result.message, result.ok);
    } else {
      download(await res.blob(), res.headers.get("Content-Disposition") || "");
      show("Done. Your download has started.", true);
    }
    $("password").value = "";
    await loadHistory();
  } catch {
    show("Could not reach the server. Check that it is running.", false);
  } finally {
    $("go").disabled = false;
  }
});

update();
loadHistory();
