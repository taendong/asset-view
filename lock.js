/*
 * 잠금 뷰어 — 암호화된 data.json.enc 를 비밀번호로 풀어 앱에 넘깁니다.
 *
 * 이 파일은 공개 뷰어 저장소(asset-view)에 올라가는 유일한 동작 코드입니다.
 * 평문 데이터는 여기에도, 이 저장소에도 없습니다.
 *
 * 동작: 앱 번들이 실행되기 전에 fetch 를 가로채 data.json 요청을 붙잡아 두고,
 *       비밀번호가 맞으면 복호화한 JSON 으로 응답합니다.
 */
(function () {
  "use strict";

  var ENC_URL = "./data.json.enc";
  var KEY_STORE = "tangdung.viewer.key.v1";
  var ITER_FALLBACK = 210000;

  /* ---------- data.json 요청 가로채기 ---------- */
  var resolveData, rejectData;
  var dataPromise = new Promise(function (res, rej) {
    resolveData = res;
    rejectData = rej;
  });
  var nativeFetch = window.fetch ? window.fetch.bind(window) : null;

  window.fetch = function (input, init) {
    var url = typeof input === "string" ? input : (input && input.url) || "";
    if (/data\.json(\?|#|$)/.test(url)) {
      return dataPromise.then(function (data) {
        return new Response(JSON.stringify(data), {
          status: 200,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        });
      });
    }
    if (nativeFetch) return nativeFetch(input, init);
    return Promise.reject(new Error("fetch 를 쓸 수 없습니다"));
  };

  /* ---------- helpers ---------- */
  function b64ToBytes(s) {
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  var enc = new TextEncoder();
  var dec = new TextDecoder();

  function deriveKey(password, salt, iter) {
    if (!window.crypto || !crypto.subtle) return Promise.reject(new Error("이 브라우저에서는 암호 해독을 지원하지 않습니다"));
    return crypto.subtle
      .importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"])
      .then(function (base) {
        return crypto.subtle.deriveKey(
          { name: "PBKDF2", salt: salt, iterations: iter, hash: "SHA-256" },
          base,
          { name: "AES-GCM", length: 256 },
          true,
          ["decrypt"]
        );
      });
  }

  function decryptWith(key, env) {
    var raw = b64ToBytes(env.ct);
    var tag = raw.slice(raw.length - 16);
    var data = raw.slice(0, raw.length - 16);
    var buf = new Uint8Array(data.length + tag.length);
    buf.set(data, 0);
    buf.set(tag, data.length);
    return crypto.subtle
      .decrypt({ name: "AES-GCM", iv: b64ToBytes(env.iv) }, key, buf)
      .then(function (plain) {
        return JSON.parse(dec.decode(plain));
      });
  }

  function loadEnvelope() {
    return fetch(ENC_URL, { cache: "no-store" }).then(function (res) {
      if (!res.ok) throw new Error("데이터 파일을 찾지 못했습니다 (" + res.status + ")");
      return res.json();
    });
  }

  /* ---------- 화면 ---------- */
  var overlay = null;

  function buildOverlay() {
    var wrap = document.createElement("div");
    wrap.id = "viewer-lock";
    wrap.innerHTML =
      '<div style="position:fixed;inset:0;z-index:2147483000;background:#f6f7f9;display:flex;align-items:center;justify-content:center;padding:24px;-webkit-font-smoothing:antialiased">' +
      '<div style="width:100%;max-width:360px;background:#fff;border-radius:16px;box-shadow:0 8px 30px rgba(0,0,0,.10);padding:24px 22px 20px">' +
      '<div style="font-size:17px;font-weight:700;color:#111;letter-spacing:-.2px">탱둥 자산</div>' +
      '<div style="margin-top:6px;font-size:13px;line-height:1.5;color:#6b7280">이 기기에서 처음 여는 경우에만 비밀번호를 묻습니다.</div>' +
      '<form id="viewer-lock-form" style="margin-top:18px">' +
      '<input id="viewer-lock-input" type="password" inputmode="text" autocomplete="current-password" autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="비밀번호" style="width:100%;box-sizing:border-box;font-size:16px;padding:13px 14px;border:1px solid #d1d5db;border-radius:10px;outline:none">' +
      '<label style="display:flex;align-items:center;gap:8px;margin-top:12px;font-size:13px;color:#4b5563"><input id="viewer-lock-remember" type="checkbox" checked style="width:16px;height:16px">이 기기에 기억하기</label>' +
      '<button id="viewer-lock-submit" type="submit" style="width:100%;margin-top:16px;font-size:15px;font-weight:600;color:#fff;background:#111827;border:0;border-radius:10px;padding:13px">열기</button>' +
      '<div id="viewer-lock-error" style="margin-top:12px;font-size:13px;line-height:1.5;color:#dc2626;min-height:18px"></div>' +
      "</form></div></div>";
    document.body.appendChild(wrap);
    return wrap;
  }

  function showLock(message) {
    if (!overlay) overlay = buildOverlay();
    overlay.style.display = "";
    var err = overlay.querySelector("#viewer-lock-error");
    if (err) err.textContent = message || "";
    var input = overlay.querySelector("#viewer-lock-input");
    if (input) {
      input.value = "";
      setTimeout(function () {
        input.focus();
      }, 50);
    }
  }

  function hideLock() {
    if (overlay) overlay.style.display = "none";
  }

  function fail(message) {
    var err = overlay && overlay.querySelector("#viewer-lock-error");
    if (err) err.textContent = message;
    var btn = overlay && overlay.querySelector("#viewer-lock-submit");
    if (btn) btn.disabled = false;
  }

  function open(data) {
    hideLock();
    resolveData(data);
  }

  /* ---------- 저장된 키 ---------- */
  function loadStoredKey() {
    try {
      var raw = localStorage.getItem(KEY_STORE);
      if (!raw) return null;
      return { raw: raw };
    } catch (e) {
      return null;
    }
  }

  function storeKeyBytes(bytes) {
    try {
      var bin = "";
      for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      localStorage.setItem(KEY_STORE, btoa(bin));
    } catch (e) {}
  }

  function importStoredKey(rawB64) {
    return crypto.subtle.importKey("raw", b64ToBytes(rawB64), { name: "AES-GCM" }, true, ["decrypt"]);
  }

  /* ---------- 시작 ---------- */
  var envelopePromise = null;
  function envelope() {
    if (!envelopePromise) envelopePromise = loadEnvelope();
    return envelopePromise;
  }

  function attempt(key) {
    return envelope().then(function (env) {
      return decryptWith(key, env);
    });
  }

  function start() {
    var stored = loadStoredKey();
    var first = stored
      ? importStoredKey(stored.raw).then(attempt)
      : Promise.reject(new Error("stored-key-absent"));

    first.then(
      function (data) {
        open(data);
      },
      function () {
        /* 저장된 키가 없거나 더 이상 맞지 않음 → 비밀번호 입력 */
        showLock("");
        bindForm();
      }
    );

    /* 암호문이 없는 경우(첫 배포 전) 안내 */
    envelope().catch(function (e) {
      showLock(e.message || "데이터를 불러오지 못했습니다");
      bindForm();
    });
  }

  var bound = false;
  function bindForm() {
    if (bound || !overlay) return;
    bound = true;
    var form = overlay.querySelector("#viewer-lock-form");
    var input = overlay.querySelector("#viewer-lock-input");
    var remember = overlay.querySelector("#viewer-lock-remember");
    var submit = overlay.querySelector("#viewer-lock-submit");

    function submitForm(evt) {
      if (evt) evt.preventDefault();
      var pw = input.value;
      if (!pw) return;
      submit.disabled = true;
      fail("");
      envelope()
        .then(function (env) {
          return deriveKey(pw, b64ToBytes(env.salt), env.iter || ITER_FALLBACK).then(function (key) {
            return decryptWith(key, env).then(function (data) {
              if (remember && remember.checked) {
                crypto.subtle.exportKey("raw", key).then(function (raw) {
                  storeKeyBytes(new Uint8Array(raw));
                });
              }
              open(data);
            });
          });
        })
        .catch(function (e) {
          try {
            localStorage.removeItem(KEY_STORE);
          } catch (err) {}
          submit.disabled = false;
          fail(e && e.name === "OperationError" ? "비밀번호가 맞지 않습니다" : (e && e.message) || "열지 못했습니다");
        });
    }

    form.addEventListener("submit", submitForm);
    input.addEventListener("keydown", function (e) {
      if (e.key === "Enter") submitForm(e);
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
