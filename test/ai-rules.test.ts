// AI features: keys sent to the browser, AI output run as code or HTML, user input inside the
// AI's instructions (prompt injection), and the API keys AI and email apps commonly leak.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanCode } from "../src/scanners/code.ts";
import { scanSecrets } from "../src/scanners/secrets.ts";
import { classify } from "../src/catalog.ts";

const files = (o: Record<string, string>) => Object.entries(o).map(([rel, text]) => ({ rel, abs: rel, text, lines: text.split("\n"), size: text.length }));
const rules = async (o: Record<string, string>) => [...await scanCode(files(o) as any), ...await scanSecrets(files(o) as any)].map((f) => f.rule);

test("AI mistakes in code are found", async () => {
  const r = await rules({
    "app/chat.tsx": "const k = process.env.NEXT_PUBLIC_GEMINI_API_KEY;\nexport const C = ({ aiReply }) => <div dangerouslySetInnerHTML={{ __html: aiReply }} />;\n",
    "server/ai.ts": "await openai.chat.completions.create({ messages: [{ role: \"system\", content: `You help ${req.body.name}` }] });\nbox.innerHTML = completion.choices[0].message.content;\n",
    "bot.py": "msgs = [{\"role\": \"system\", \"content\": f\"You are helping {request.json['name']}\"}]\n",
  });
  for (const id of ["code.js.ai-key-in-browser", "code.js.ai-output-as-code", "code.js.prompt-injection", "code.py.prompt-injection"]) assert.ok(r.includes(id), id);
});

test("safe AI code is left alone", async () => {
  const r = await rules({
    "server/ai.ts": "const key = process.env.GEMINI_API_KEY;\nconst out = await model.generateContent(prompt);\nres.json({ text: out.response.text() });\nconst messages = [{ role: \"system\", content: SYSTEM }, { role: \"user\", content: req.body.message }];\n",
    "app/page.tsx": "const url = process.env.NEXT_PUBLIC_API_URL;\nreturn <p>{aiReply}</p>;\n",
  });
  assert.deepEqual(r.filter((x) => /ai-|prompt/.test(x)), []);
});

test("AI, email and media keys are caught", async () => {
  // Built from pieces so no key-shaped text sits in this file (GitHub's own scanner would block it).
  const k = (...p: string[]) => p.join("");
  const r = await rules({ "cfg.ts": [
    `const groq = "${k("gsk", "_", "u8jzPde0IgxLd6GncfBAepfJBd0Kh8oOOL8dKLzdocJ2isAjIhKt")}";`,
    `const rs = "${k("re", "_", "J0RlT9ab", "_", "Qm3kVx8PzL2wN7cHd5sYt4uFg1e")}";`,
    `const hf = "${k("hf", "_", "QwErTyUiOpAsDfGhJkLzXcVbNmQwErTyUi")}";`,
    `const c = "${k("cloudinary", "://", "874512936512347", ":", "Zx9Lk2mQp7Rt5Wv8Bn3Hj6Gf1Dc", "@campus")}";`,
  ].join("\n") });
  for (const id of ["secret.groq-key", "secret.resend-key", "secret.huggingface-token", "secret.cloudinary-url"]) assert.ok(r.includes(id), id);
});

test("the new rules map to recognised weaknesses", () => {
  assert.equal(classify("code.js.prompt-injection")?.cwe, "CWE-1427");
  assert.equal(classify("code.js.ai-output-as-code")?.cwe, "CWE-94");
});
