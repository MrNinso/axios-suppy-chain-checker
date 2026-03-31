#!/usr/bin/env bun

import { existsSync, readdirSync, statSync, readFileSync } from "fs"
import { join } from "path"
import os from "os"

interface PlataError {
    errorID: string
    msg: string
    error?: any
}

type PlataResult<T> = (T & { errorID?: undefined }) | PlataError
type PlataPromise<T> = Promise<PlataResult<T>>

const COLORS = {
    RED: "\x1b[31m",
    YELLOW: "\x1b[33m",
    GREEN: "\x1b[32m",
    CYAN: "\x1b[36m",
    BOLD: "\x1b[1m",
    NC: "\x1b[0m",
}

let FOUND = 0

const ROOT = process.argv[2] || process.cwd()
const TEMP = process.env.TEMP || os.tmpdir()
const PROGRAMDATA = process.env.PROGRAMDATA || "C:\\ProgramData"

function log(msg: string) {
    console.log(msg)
}

function found(msg: string) {
    FOUND++
    log(`${COLORS.RED}[!!!] ${msg}${COLORS.NC}`)
}

function safe(msg: string) {
    log(`${COLORS.GREEN}[✓] ${msg}${COLORS.NC}`)
}

function warn(msg: string) {
    log(`${COLORS.YELLOW}[!] ${msg}${COLORS.NC}`)
}

function section(msg: string) {
    log(`\n${COLORS.CYAN}[*] ${msg}${COLORS.NC}`)
}

function run(cmd: string[]): string {
    try {
        const proc = Bun.spawnSync(cmd, {
            stdout: "pipe",
            stderr: "pipe",
        })
        return proc.stdout.toString()
    } catch {
        return ""
    }
}

// ============================================================================
// 1. FILESYSTEM (WINDOWS)
// ============================================================================
function checkFilesystem() {
    section("Filesystem (Windows IOCs)")

    const paths = [
        `${PROGRAMDATA}\\wt.exe`,
        `${TEMP}\\6202033.vbs`,
        `${TEMP}\\6202033.ps1`,
        `${TEMP}\\6202033`,
    ]

    let hit = false

    for (const p of paths) {
        if (existsSync(p)) {
            found(`IOC found: ${p}`)
            hit = true
        }
    }

    if (!hit) safe("No filesystem IOCs")
}

// ============================================================================
// 2. NETWORK (WINDOWS)
// ============================================================================
function checkNetwork() {
    section("Network connections")

    const output = run(["netstat", "-ano"])

    const indicators = ["142.11.206.73", "sfrclak", "packages.npm.org"]

    let hit = false

    for (const i of indicators) {
        if (output.toLowerCase().includes(i)) {
            found(`Connection to ${i}`)
            hit = true
        }
    }

    if (!hit) safe("No suspicious connections")
}

// ============================================================================
// 3. PROCESSES (WINDOWS)
// ============================================================================
function checkProcesses() {
    section("Processes")

    const output = run(["tasklist"])

    const patterns = ["ld.py", "6202033", "sfrclak", "wt.exe"]

    let hit = false

    for (const p of patterns) {
        if (output.toLowerCase().includes(p)) {
            found(`Process match: ${p}`)
            hit = true
        }
    }

    if (!hit) safe("No suspicious processes")
}

// ============================================================================
// 4. GLOBAL PACKAGES
// ============================================================================
function checkGlobalPackages() {
    section("Global npm")

    const npm = run(["npm", "list", "-g", "--depth=0"])

    if (!npm) {
        warn("npm not found")
        return
    }

    if (npm.includes("axios@1.14.1") || npm.includes("axios@0.30.4")) {
        found("Compromised axios globally")
    }

    if (npm.includes("plain-crypto-js")) {
        found("plain-crypto-js globally")
    }
}

// ============================================================================
// 5. LOCKFILES
// ============================================================================
function scanLockfile(path: string) {
    try {
        const txt = readFileSync(path, "utf-8")

        if (txt.includes("axios@1.14.1") || txt.includes("axios@0.30.4")) {
            found(`axios compromised in ${path}`)
        }

        if (txt.includes("plain-crypto-js")) {
            found(`plain-crypto-js in ${path}`)
        }
    } catch { }
}

function walk(dir: string, depth = 0) {
    if (depth > 6) return

    let entries: string[]
    try {
        entries = readdirSync(dir)
    } catch {
        return
    }

    for (const e of entries) {
        const full = join(dir, e)

        try {
            const stat = statSync(full)

            if (stat.isDirectory()) {
                if (e === "node_modules" || e === ".git") continue
                walk(full, depth + 1)
            } else {
                if (
                    e === "package-lock.json" ||
                    e === "yarn.lock" ||
                    e === "pnpm-lock.yaml"
                ) {
                    scanLockfile(full)
                }
            }
        } catch { }
    }
}

function checkLockfiles() {
    section("Lockfiles")
    walk(ROOT)
    safe("Lockfile scan complete")
}

// ============================================================================
// 6. NODE_MODULES
// ============================================================================
function inspectNodeModules(nm: string) {
    const axiosPkg = join(nm, "axios", "package.json")

    if (existsSync(axiosPkg)) {
        try {
            const pkg = JSON.parse(readFileSync(axiosPkg, "utf-8"))
            if (["1.14.1", "0.30.4"].includes(pkg.version)) {
                found(`axios ${pkg.version} at ${nm}`)
            }
        } catch { }
    }

    if (existsSync(join(nm, "plain-crypto-js"))) {
        found(`plain-crypto-js at ${nm}`)
    }
}

function scanNodeModules(dir: string, depth = 0) {
    if (depth > 5) return

    let entries: string[]
    try {
        entries = readdirSync(dir)
    } catch {
        return
    }

    for (const e of entries) {
        const full = join(dir, e)

        try {
            const stat = statSync(full)

            if (stat.isDirectory()) {
                if (e === "node_modules") {
                    inspectNodeModules(full)
                } else {
                    scanNodeModules(full, depth + 1)
                }
            }
        } catch { }
    }
}

function checkNodeModules() {
    section("node_modules")
    scanNodeModules(ROOT)
    safe("node_modules scan complete")
}

// ============================================================================
// MAIN
// ============================================================================
async function main(): PlataPromise<true> {
    try {
        log(`Scan root: ${ROOT}`)

        checkFilesystem()
        checkNetwork()
        checkProcesses()
        checkGlobalPackages()
        checkLockfiles()
        checkNodeModules()

        console.log("\n==============================\n")

        if (FOUND > 0) {
            log(`${COLORS.RED}⚠️ ${FOUND} issue(s) found${COLORS.NC}`)
        } else {
            log(`${COLORS.GREEN}✅ Clean${COLORS.NC}`)
        }

        return true
    } catch (error) {
        return {
            errorID: "WIN_SCAN_FAIL",
            msg: "Failed to execute scanner",
            error,
        }
    }
}

console.log(await main())