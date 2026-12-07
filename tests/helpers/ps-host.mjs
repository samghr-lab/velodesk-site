/* Which PowerShell the agent tests drive. Default: pwsh 7 (Linux/any). VELODESK_PS_EXE=<path to powershell.exe> runs the SAME tests against Windows PowerShell 5.1
   (the host the Agent really runs under); in that case no minimum version is enforced and the result IS Windows evidence only if run on real Windows 11. */
import { spawnSync } from "node:child_process";
export const PS_MAJOR = (exe) => { const r = spawnSync(exe, ["-NoProfile", "-Command", "$PSVersionTable.PSVersion.Major"], { encoding: "utf8" }); return r.status === 0 ? Number(r.stdout.trim()) : 0; };
export const PWSH = (() => { const o = process.env.VELODESK_PS_EXE; if (o) { if (!PS_MAJOR(o)) throw new Error("VELODESK_PS_EXE does not run: " + o); return o; } for (const c of ["pwsh", "/tmp/pwsh/pwsh"]) if (PS_MAJOR(c) >= 7) return c; return null; })();
export const PS_ENV = { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" };
