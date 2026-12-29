// Runs Sarab inside the browser: Python itself, compiled for the browser (Pyodide), in a worker.
// The worker is started from a blob, so it obeys this page's Content-Security-Policy: it can only read
// files from this site, and nothing here can send your log anywhere else.
"use strict";
(() => {
  const base = new URL(".", location.href).href;
  const code = `
    const base = ${JSON.stringify(base)};
    const ready = (async () => {
      const { loadPyodide } = await import(base + "pyodide/pyodide.mjs");
      const py = await loadPyodide({ indexURL: base + "pyodide/" });
      py.unpackArchive(await (await fetch(base + "sarab.zip")).arrayBuffer(), "zip");
      py.runPython("from browser import example_json, scan_json");
      return py;
    })();
    onmessage = async ({ data: { id, file, name } }) => {
      try {
        const py = await ready;
        let made;
        if (file) {
          py.FS.mkdirTree("/log");                          // the file is read from disk as needed, not copied
          py.FS.mount(py.FS.filesystems.WORKERFS, { blobs: [{ name: "file", data: file }] }, "/log");
          try { made = py.globals.get("scan_json")("/log/file", name); } finally { py.FS.unmount("/log"); }
        } else made = py.globals.get("example_json")();
        postMessage({ id, answer: JSON.parse(made) });
      } catch (e) { postMessage({ id, failed: String(e).slice(-300) }); }
    };`;
  const waiting = new Map();
  let worker, last = 0;
  function start() {
    const url = URL.createObjectURL(new Blob([code], { type: "text/javascript" }));
    worker = new Worker(url, { type: "module" });
    worker.onmessage = ({ data: { id, answer, failed } }) => {
      const w = waiting.get(id); waiting.delete(id);
      if (failed) { console.error(failed); w.reject(new Error(failed)); } else w.resolve(answer);
    };
    worker.onerror = e => { console.error(e.message); waiting.forEach(w => w.reject(e)); waiting.clear(); worker = null; };
  }
  const run = (message) => new Promise((resolve, reject) => {
    if (!worker) start();
    waiting.set(++last, { resolve, reject });
    worker.postMessage({ id: last, ...message });
  });
  start();                                                // get ready while the person reads the page
  window.SARAB = {
    example: () => run({}),
    scan: (file, name) => run({ file, name }),
    most: 2 * 1024 ** 3,
    text: {
      en: { types: "JSON, CSV or plain text, up to 2 GB. For Windows .evtx files, use the app.",
            private: "Sarab runs inside this page. The file stays in your browser and is not sent anywhere.",
            working: "Checking… The first time takes a few seconds, while Sarab starts.",
            slow: "Checking… Big files can take many minutes here. The Windows app is faster.",
            big: "The file is too big for this page. Use the Windows app or the command line.",
            failed: "Sarab could not start in this browser. Reload the page, or use the Windows app." },
      ar: { types: "ملفات JSON أو CSV أو نص عادي، حتى 2 غيغابايت. لملفات ويندوز evtx استخدم التطبيق.",
            private: "يعمل سراب داخل هذه الصفحة. يبقى الملف في متصفحك ولا يُرسل إلى أي مكان.",
            working: "جارٍ الفحص… تستغرق المرة الأولى بضع ثوانٍ ريثما يبدأ سراب.",
            slow: "جارٍ الفحص… قد تستغرق الملفات الكبيرة دقائق كثيرة هنا. تطبيق ويندوز أسرع.",
            big: "الملف أكبر من أن تفحصه هذه الصفحة. استخدم تطبيق ويندوز أو سطر الأوامر.",
            failed: "تعذّر تشغيل سراب في هذا المتصفح. أعد تحميل الصفحة، أو استخدم تطبيق ويندوز." }
    }
  };
})();
