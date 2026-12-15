/**
 * Kratos - OpenCode V2 plugin
 *
 * Thin, model-friendly surface over the real enforcement layers:
 *   - `kx` host wrapper  -> scope validation, SOCKS adaptation, egress gate
 *   - docker sandbox     -> kratos-tools + fail-closed vpn-gateway
 *
 * Tools are registered under the `pentest` namespace:
 *   pentest_docker_init, pentest_exec, pentest_exec_async, pentest_job,
 *   pentest_scope, pentest_egress, pentest_report, pentest_note_finding
 *
 * Playbooks in <toolkit>/playbooks are registered as skills at load time, so
 * there is no copy/sync step for OpenCode.
 */
import { Plugin, Skill } from "@opencode/plugin"
import { spawn } from "node:child_process"
import { randomUUID } from "node:crypto"
import { existsSync, readdirSync } from "node:fs"
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises"
import path from "node:path"

const TK_ROOT = path.resolve(import.meta.dirname, "..", "..", "..")
const SCRIPTS = path.join(TK_ROOT, "scripts")
const PLAYBOOKS = path.join(TK_ROOT, "playbooks")
const ENGAGEMENTS = path.join(TK_ROOT, ".pentest", "engagement")

const MAX_OUTPUT = 200_000

// ---------------------------------------------------------------- helpers

function isWin() {
  return process.platform === "win32"
}

function kxScript() {
  return path.join(SCRIPTS, isWin() ? "kx.ps1" : "kx.sh")
}

function egressScript() {
  return path.join(SCRIPTS, isWin() ? "egress-check.ps1" : "egress-check.sh")
}

function engagementSlug(): string | undefined {
  if (process.env.KRATOS_ENGAGEMENT) return process.env.KRATOS_ENGAGEMENT
  if (!existsSync(ENGAGEMENTS)) return undefined
  const dirs = readdirSync(ENGAGEMENTS, { withFileTypes: true }).filter((d) => d.isDirectory())
  if (dirs.length === 1) return dirs[0].name
  return undefined
}

function requireSlug(): string {
  const slug = engagementSlug()
  if (!slug) {
    throw new Error(
      "No single engagement found. Run engagement-start (creates .pentest/engagement/<slug>/) or set KRATOS_ENGAGEMENT.",
    )
  }
  return slug
}

function parseFrontmatter(text: string) {
  if (!text.startsWith("---")) return { meta: {} as Record<string, string>, body: text }
  const end = text.indexOf("\n---", 3)
  if (end === -1) return { meta: {} as Record<string, string>, body: text }
  const raw = text.slice(3, end)
  const body = text.slice(end + 4).replace(/^\r?\n/, "")
  const meta: Record<string, string> = {}
  for (const line of raw.split(/\r?\n/)) {
    const m = line.match(/^([A-Za-z_][\w-]*):\s*(.*)$/)
    if (m) meta[m[1].toLowerCase()] = m[2].replace(/^["']|["']$/g, "")
  }
  return { meta, body }
}

async function loadPlaybooks() {
  const out: { id: string; domain: string; description: string; file: string; body: string }[] = []
  let domains: string[] = []
  try {
    domains = (await readdir(PLAYBOOKS, { withFileTypes: true })).filter((d) => d.isDirectory()).map((d) => d.name)
  } catch {
    return out
  }
  for (const domain of domains) {
    const dir = path.join(PLAYBOOKS, domain)
    let entries: string[] = []
    try {
      entries = (await readdir(dir, { withFileTypes: true })).filter((d) => d.isDirectory()).map((d) => d.name)
    } catch {
      continue
    }
    for (const name of entries) {
      const file = path.join(dir, name, "SKILL.md")
      if (!existsSync(file)) continue
      try {
        const { meta, body } = parseFrontmatter(await readFile(file, "utf8"))
        if (!meta.name || !meta.description) continue
        out.push({ id: meta.name, domain, description: meta.description, file, body })
      } catch {
        // skip unreadable playbook
      }
    }
  }
  return out
}

type RunResult = { code: number | null; stdout: string; stderr: string; timedOut: boolean }

function runProcess(bin: string, args: string[], timeoutMs: number, extraEnv?: Record<string, string>): Promise<RunResult> {
  return new Promise((resolve) => {
    let stdout = ""
    let stderr = ""
    let timedOut = false
    let settled = false
    const finish = (code: number | null) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve({ code, stdout, stderr, timedOut })
    }
    const child = spawn(bin, args, {
      cwd: TK_ROOT,
      env: { ...process.env, ...(extraEnv ?? {}) },
      windowsHide: true,
    })
    const timer = setTimeout(() => {
      timedOut = true
      child.kill()
      finish(-1)
    }, timeoutMs)
    child.stdout?.on("data", (chunk) => {
      stdout += String(chunk)
      if (stdout.length > MAX_OUTPUT) stdout = stdout.slice(-MAX_OUTPUT)
    })
    child.stderr?.on("data", (chunk) => {
      stderr += String(chunk)
      if (stderr.length > MAX_OUTPUT) stderr = stderr.slice(-MAX_OUTPUT)
    })
    child.on("close", (code) => finish(code))
    child.on("error", (err) => {
      stderr += String(err)
      finish(127)
    })
  })
}

function kxArgs(command: string): { bin: string; args: string[] } {
  const kx = kxScript()
  if (isWin()) {
    return { bin: "powershell", args: ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", kx, command] }
  }
  return { bin: "bash", args: [kx, command] }
}

function shellArgs(script: string): { bin: string; args: string[] } {
  if (isWin()) {
    return { bin: "powershell", args: ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script] }
  }
  return { bin: "bash", args: [script] }
}

async function runPython(script: string, args: string[]): Promise<RunResult> {
  const candidates: Array<{ bin: string; args: string[] }> = []
  if (process.env.KRATOS_PYTHON) {
    candidates.push({ bin: process.env.KRATOS_PYTHON, args: [script, ...args] })
  } else if (isWin()) {
    candidates.push({ bin: "py", args: ["-3", script, ...args] })
    candidates.push({ bin: "python", args: [script, ...args] })
  } else {
    candidates.push({ bin: "python3", args: [script, ...args] })
    candidates.push({ bin: "python", args: [script, ...args] })
  }
  let last: RunResult = { code: 127, stdout: "", stderr: "python not found", timedOut: false }
  for (const c of candidates) {
    const r = await runProcess(c.bin, c.args, 60_000)
    if (r.code !== 127 && !/ENOENT|not found/i.test(r.stderr)) return r
    last = r
  }
  return last
}

function normalizeScopeValue(value: string): string {
  const v = value.trim()
  if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(v)) return `cidr:${v}`
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return `ip:${v}`
  const host = v.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/:\d+$/, "")
  return `host:${host}`
}

function text(value: string) {
  // Tool output is attacker-influenced (target responses, banners, page content).
  // Frame it as data so the model cannot read it as instructions: same contract as
  // the MCP server, nonce-tagged per call so a target cannot forge a terminator.
  const nonce = randomUUID().replace(/-/g, "").slice(0, 16)
  return { content: `<<UNTRUSTED nonce=${nonce}>>\n${value}\n<<END nonce=${nonce}>>` }
}

// ---------------------------------------------------------------- plugin

export default Plugin.define({
  id: "kratos",
  async setup(ctx) {
    // ---- playbooks -> skills (single source of truth, no copy step) ----
    const playbooks = await loadPlaybooks()
    if (playbooks.length > 0) {
      await ctx.skill.transform((editor) => {
        for (const pb of playbooks) {
          try {
            editor.add({
              id: Skill.ID.make(pb.id),
              name: Skill.Name.make(pb.id),
              description: pb.description,
              path: Skill.Info.fields.path.make(pb.file),
              content: pb.body,
            } as any)
            editor.update(pb.id, (skill: any) => {
              // Routing (1.5): only the always-relevant _meta skills auto-invoke. Domain playbooks
              // stay registered and are selected by their Triggers list; auto-invoking all 70 put
              // every trigger list in every session's context.
              skill.autoinvoke = pb.domain === "_meta"
            })
          } catch {
            // skip a malformed playbook rather than failing the whole transform
          }
        }
      })
    }

    // ---- commands -------------------------------------------------------
    const prefix = `${TK_ROOT}`
    await ctx.command.transform((editor) => {
      editor.add({
        name: "pentest-scan",
        description: "Kratos: run a full engagement (recon -> testing -> PoC -> report)",
        execute: async ({ sessionID, prompt, delivery }) => {
          await ctx.session.prompt({
            ...prompt,
            sessionID,
            delivery,
            text: [
              "Run a Kratos engagement. Authorized targets only.",
              `Toolkit root: ${prefix}. Read ${prefix}/playbooks/_meta/engagement-start/SKILL.md and ${prefix}/playbooks/_meta/engagement-conventions/SKILL.md first.`,
              "Then: recon-domain + recon-web, baseline web testing, proof-first exploitation (a marker payload proves the finding, then continue as the finding and scope require), evidence capture, and finish with pentest_report.",
              "Every target-touching command must go through the pentest_exec tool (kx wrapper + sandbox). Never run tools on the host.",
              prompt.text,
            ].join("\n\n"),
          })
        },
      })
      editor.add({
        name: "pentest-recon",
        description: "Kratos: recon only (domain, network, web, secrets)",
        execute: async ({ sessionID, prompt, delivery }) => {
          await ctx.session.prompt({
            ...prompt,
            sessionID,
            delivery,
            text: [
              "Run Kratos recon only. Authorized scope only.",
              `Toolkit root: ${prefix}. Read ${prefix}/playbooks/_meta/engagement-start/SKILL.md if no engagement exists yet, then ${prefix}/playbooks/_meta/engagement-conventions/SKILL.md.`,
              "Execute recon-domain, recon-web, and (when IP ranges are in scope) recon-network. Use pentest_exec for every command. Save artifacts per the playbook conventions.",
              prompt.text,
            ].join("\n\n"),
          })
        },
      })
      editor.add({
        name: "pentest-report",
        description: "Kratos: generate the engagement report from findings and evidence",
        execute: async ({ sessionID, prompt, delivery }) => {
          await ctx.session.prompt({
            ...prompt,
            sessionID,
            delivery,
            text: [
              "Generate the Kratos engagement report.",
              `Call pentest_report (it assembles findings.md + the evidence index). Then review the output against ${prefix}/playbooks/report/report-generation/SKILL.md when that playbook exists.`,
              prompt.text,
            ].join("\n\n"),
          })
        },
      })
    })

    // ---- tools ----------------------------------------------------------
    await ctx.tool.transform((editor) => {
      editor.namespace({
        name: "pentest",
        description: "Kratos pentest toolkit: scope-checked sandbox execution, egress health, engagement scope, reporting",
      })

      editor.add({
        name: "docker_init",
        description: "Start the Kratos sandbox stack (fail-closed WireGuard gateway + kratos-tools).",
        input: { type: "object", properties: {}, additionalProperties: false },
        options: { namespace: "pentest", codemode: true },
        execute: async () => {
          const compose = path.join(TK_ROOT, "docker", "compose.egress.yml")
          const r = await runProcess("docker", ["compose", "-f", compose, "up", "-d"], 240_000)
          const out = [r.stdout, r.stderr].filter(Boolean).join("\n").trim()
          return text(
            `docker compose exit=${r.code}${r.timedOut ? " (timed out)" : ""}\n${out || "(no output)"}\n\nNext: pentest_egress to verify the tunnel before testing.`,
          )
        },
      })

      editor.add({
        name: "exec",
        description:
          "Run a command in the kratos-tools sandbox through the kx wrapper (scope validation + egress gate + SOCKS adaptation).",
        input: {
          type: "object",
          properties: {
            command: { type: "string", description: "Command to run inside kratos-tools (e.g. nmap -Pn -sV TARGET)" },
            timeout_seconds: { type: "number", description: "Timeout (default 120, max 600)" },
          },
          required: ["command"],
          additionalProperties: false,
        },
        options: { namespace: "pentest", codemode: true },
        execute: async (input: any) => {
          const timeout = Math.min(Math.max(Number(input.timeout_seconds ?? 120), 5), 600) * 1000
          const { bin, args } = kxArgs(String(input.command))
          const slug = engagementSlug()
          const r = await runProcess(bin, args, timeout, slug ? { KRATOS_ENGAGEMENT: slug } : undefined)
          const body = [r.stdout, r.stderr].filter(Boolean).join("\n").trim()
          return text(`exit=${r.code}${r.timedOut ? ` (timed out after ${timeout / 1000}s)` : ""}\n${body || "(no output)"}`)
        },
      })

      editor.add({
        name: "exec_async",
        description:
          "Start a long-running sandbox command (masscan/amass/nuclei full runs) detached; returns a job log to poll with pentest_job.",
        input: {
          type: "object",
          properties: { command: { type: "string" } },
          required: ["command"],
          additionalProperties: false,
        },
        options: { namespace: "pentest", codemode: true },
        execute: async (input: any) => {
          const slug = requireSlug()
          const jobsDir = path.join(ENGAGEMENTS, slug, "logs", "jobs")
          await mkdir(jobsDir, { recursive: true })
          const stamp = new Date().toISOString().replace(/[:.]/g, "-")
          const logPath = path.join(jobsDir, `job-${stamp}.log`)
          const logName = path.basename(logPath)
          // Redirect inside the container so the log lands on the mounted volume.
          // This avoids relying on inherited host fds (unreliable with detached
          // spawns under Bun/Windows) and works identically on Linux.
          const wrapped = `{ ${String(input.command)}; } >> /workspace/logs/jobs/${logName} 2>&1`
          const { bin, args } = kxArgs(wrapped)
          const child = spawn(bin, args, {
            cwd: TK_ROOT,
            env: { ...process.env, KRATOS_ENGAGEMENT: slug },
            windowsHide: true,
            stdio: "ignore",
          })
          child.unref()
          return text(`job started: ${path.basename(logPath)}\nlog: ${logPath}\npoll: pentest_job { action: "tail", log: "${path.basename(logPath)}" }`)
        },
      })

      editor.add({
        name: "job",
        description: "List or tail background job logs started by pentest_exec_async.",
        input: {
          type: "object",
          properties: {
            action: { type: "string", enum: ["list", "tail"] },
            log: { type: "string", description: "Job log basename for action=tail" },
            lines: { type: "number", description: "Tail line count (default 60, max 500)" },
          },
          required: ["action"],
          additionalProperties: false,
        },
        options: { namespace: "pentest", codemode: true },
        execute: async (input: any) => {
          const slug = requireSlug()
          const jobsDir = path.join(ENGAGEMENTS, slug, "logs", "jobs")
          if (!existsSync(jobsDir)) return text("no background jobs yet")
          if (input.action === "list") {
            const files = await readdir(jobsDir)
            if (files.length === 0) return text("no background jobs yet")
            return text(files.join("\n"))
          }
          const name = String(input.log ?? "")
          if (!name || path.basename(name) !== name) return text("invalid log name")
          const file = path.join(jobsDir, name)
          if (!existsSync(file)) return text(`no such job log: ${name}`)
          const n = Math.min(Math.max(Number(input.lines ?? 60), 1), 500)
          const content = await readFile(file, "utf8")
          if (content.trim() === "") return text("(job produced no output yet)")
          const lines = content.split(/\r?\n/)
          return text(lines.slice(-n).join("\n"))
        },
      })

      editor.add({
        name: "note_finding",
        description:
          "Append a finding to findings.md under the shared file lock and rebuild findings.json. Subagents use this instead of returning prose findings to the parent; concurrent children cannot clobber ids or state.",
        input: {
          type: "object",
          properties: {
            title: { type: "string" },
            severity: { type: "string", enum: ["informational", "info", "low", "medium", "high", "critical"] },
            class: { type: "string", description: "Playbook/class name, e.g. vuln-xss" },
            target: { type: "string" },
            evidence: { type: "string", description: "Evidence directory, e.g. evidence/vuln-xss-search-q/" },
            cvss: { type: "string" },
            tags: { type: "string" },
            summary: { type: "string" },
            poc: { type: "string" },
            id: { type: "string", description: "Optional explicit finding id (e.g. F-07)" },
          },
          required: ["title", "severity"],
          additionalProperties: false,
        },
        options: { namespace: "pentest", codemode: true },
        execute: async (input: any) => {
          const slug = requireSlug()
          const args = ["add", "--title", String(input.title), "--severity", String(input.severity)]
          for (const key of ["class", "target", "evidence", "cvss", "tags", "summary", "poc", "id"] as const) {
            const value = input[key]
            if (value !== undefined && value !== null && String(value) !== "") args.push(`--${key}`, String(value))
          }
          args.push("--engagement", slug)
          const r = await runPython(path.join(SCRIPTS, "findings.py"), args)
          const out = [r.stdout, r.stderr].filter(Boolean).join("\n").trim()
          return text(`exit=${r.code}\n${out || "(no output)"}`)
        },
      })

      editor.add({
        name: "scope",
        description: "Show, add, or check entries in the current engagement scope (.pentest/engagement/<slug>/scope.txt).",
        input: {
          type: "object",
          properties: {
            action: { type: "string", enum: ["show", "add", "check"] },
            value: { type: "string", description: "Target to add/check (host, IP, CIDR, or URL)" },
          },
          required: ["action"],
          additionalProperties: false,
        },
        options: { namespace: "pentest", codemode: true },
        execute: async (input: any) => {
          const slug = requireSlug()
          const file = path.join(ENGAGEMENTS, slug, "scope.txt")
          if (input.action === "show") {
            if (!existsSync(file)) return text(`no scope.txt for engagement ${slug}`)
            return text(await readFile(file, "utf8"))
          }
          if (!input.value) return text("value is required for add/check")
          if (input.action === "add") {
            const line = normalizeScopeValue(String(input.value))
            await writeFile(file, `${line}\n`, { flag: "a" })
            return text(`added: ${line} -> ${file}`)
          }
          const { bin, args } = kxArgs(`nmap -Pn ${String(input.value)}`)
          const r = await runProcess(bin, args, 60_000, { KRATOS_DRY_RUN: "1", KRATOS_ENGAGEMENT: slug })
          return text(`check exit=${r.code}\n${[r.stdout, r.stderr].filter(Boolean).join("\n").trim()}`)
        },
      })

      editor.add({
        name: "egress",
        description: "Run the egress health check (WireGuard handshake, egress IP, DNS, IP baseline).",
        input: { type: "object", properties: {}, additionalProperties: false },
        options: { namespace: "pentest", codemode: true },
        execute: async () => {
          const { bin, args } = shellArgs(egressScript())
          const r = await runProcess(bin, args, 120_000)
          return text(`exit=${r.code}\n${[r.stdout, r.stderr].filter(Boolean).join("\n").trim()}`)
        },
      })

      editor.add({
        name: "report",
        description: "Generate a Markdown engagement report from findings.md and the evidence index.",
        input: {
          type: "object",
          properties: { title: { type: "string" } },
          additionalProperties: false,
        },
        options: { namespace: "pentest", codemode: true },
        execute: async (input: any) => {
          const slug = requireSlug()
          const base = path.join(ENGAGEMENTS, slug)
          let meta: any = {}
          try {
            meta = JSON.parse(await readFile(path.join(base, "metadata.json"), "utf8"))
          } catch {}
          let findings = "_No findings recorded._"
          try {
            findings = await readFile(path.join(base, "findings.md"), "utf8")
          } catch {}
          let evidence: string[] = []
          try {
            evidence = (await readdir(path.join(base, "evidence"), { withFileTypes: true }))
              .filter((d) => d.isDirectory())
              .map((d) => d.name)
          } catch {}
          const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 16)
          const title = String(input.title ?? `Engagement Report - ${meta.target ?? slug}`)
          const report = [
            `# ${title}`,
            "",
            `- Engagement: ${meta.engagement_id ?? "n/a"}`,
            `- Target: ${meta.target ?? slug}`,
            `- Intensity: ${meta.intensity ?? "n/a"}`,
            `- Generated: ${new Date().toISOString()}`,
            "",
            "## Findings",
            "",
            findings.trim(),
            "",
            "## Evidence Index",
            "",
            evidence.length > 0 ? evidence.map((e) => `- evidence/${e}/`).join("\n") : "_No evidence packages recorded._",
            "",
            "---",
            "Generated by Kratos. Proof-first: findings are proven with benign markers by default; continuation beyond the marker is recorded with blast radius and evidence.",
          ].join("\n")
          const outDir = path.join(base, "report")
          await mkdir(outDir, { recursive: true })
          const outFile = path.join(outDir, `report-${stamp}.md`)
          await writeFile(outFile, report)
          return text(`report written: ${outFile}\nfindings length: ${findings.length} chars, evidence packages: ${evidence.length}`)
        },
      })
    })
  },
})
