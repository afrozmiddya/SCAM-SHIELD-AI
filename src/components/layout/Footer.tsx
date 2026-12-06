import Link from "next/link";
import Image from "next/image";
import { Lock } from "lucide-react";

export function Footer() {
  return (
    <footer className="border-t border-slate-800/80 bg-[#05080d] py-8">
      <div className="mx-auto flex max-w-7xl flex-col gap-6 px-4 sm:px-6 lg:flex-row lg:items-center lg:justify-between lg:px-8">
        <div className="flex flex-col gap-1.5">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
            <Image
              src="/logo.png"
              alt="SCAM SHIELD AI logo"
              width={22}
              height={22}
              className="h-5 w-5 object-contain"
            />
            <span>SCAM SHIELD AI</span>
            <span className="rounded border border-slate-800 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
              ZERO-SSRF ENGINE
            </span>
          </div>
          <p className="text-xs text-slate-400 max-w-xl">
            Static structural inspection + Gemini AI reasoning. Server never visits
            arbitrary user-supplied URLs. Low risk scores never imply guaranteed safety.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-5 text-xs text-slate-400">
          <Link href="/analyze" className="hover:text-cyan-400 transition-colors">
            Workspace
          </Link>
          <Link href="/protection" className="hover:text-cyan-400 transition-colors">
            Protection Centre
          </Link>
          <Link href="/methodology" className="hover:text-cyan-400 transition-colors">
            Methodology &amp; Ethics
          </Link>
          <span className="inline-flex items-center gap-1 text-slate-500">
            <Lock className="h-3 w-3 text-emerald-500" />
            PromptWars x Sphoorthy
          </span>
        </div>
      </div>
    </footer>
  );
}
