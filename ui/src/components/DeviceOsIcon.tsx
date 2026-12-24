import {
  siAlmalinux,
  siAlpinelinux,
  siAndroid,
  siApple,
  siArc,
  siArchlinux,
  siBrave,
  siCentos,
  siDebian,
  siDuckduckgo,
  siElementary,
  siEndeavouros,
  siFedora,
  siFirefox,
  siFirefoxbrowser,
  siFreebsd,
  siGarudalinux,
  siGentoo,
  siGooglechrome,
  siHuawei,
  siKalilinux,
  siKde,
  siLinux,
  siLinuxmint,
  siManjaro,
  siMxlinux,
  siNetbsd,
  siNixos,
  siOpenbsd,
  siOpensuse,
  siOpenwrt,
  siOpera,
  siOperagx,
  siOpnsense,
  siPfsense,
  siPopos,
  siProxmox,
  siQubesos,
  siRaspberrypi,
  siRedhat,
  siRockylinux,
  siSafari,
  siSamsung,
  siSlackware,
  siSolus,
  siSteam,
  siSynology,
  siTails,
  siTorbrowser,
  siTruenas,
  siUbuntu,
  siUnraid,
  siVivaldi,
  siVoidlinux,
  siXiaomi,
  siZorin,
} from "simple-icons";
import type { SimpleIcon } from "simple-icons";
import { IconBrandEdge, IconBrandWindows } from "@tabler/icons-react";
import { Laptop } from "./icons.js";

interface PlatformEntry {
  id: string;
  label: string;
  patterns: RegExp[];
  icon?: SimpleIcon;
  kind?: "windows" | "edge";
  color?: string;
}

// 1) Operating Systems (checked first - preferred over browser)
const OS_PLATFORMS: PlatformEntry[] = [
  { id: "windows11", label: "Windows 11", patterns: [/\bwin(?:dows)?\s*11\b/i], kind: "windows", color: "#0078D4" },
  { id: "windows10", label: "Windows 10", patterns: [/\bwin(?:dows)?\s*10\b/i], kind: "windows", color: "#0078D4" },
  { id: "windows-server", label: "Windows Server", patterns: [/\bwindows\s*server\b/i], kind: "windows", color: "#0078D4" },
  { id: "macos", label: "macOS", patterns: [/\bmac\s?os\b/i, /\bmacbook\b/i, /\bimac\b/i, /\bmac\s?(mini|studio|pro)\b/i, /\bdarwin\b/i, /\bsequoia\b/i, /\btahoe\b/i], icon: siApple },
  { id: "ipados", label: "iPadOS", patterns: [/\bipad(?:os)?\b/i], icon: siApple },
  { id: "ios", label: "iOS", patterns: [/\bios\b/i, /\biphone\b/i], icon: siApple },
  { id: "watchos", label: "watchOS", patterns: [/\bwatchos\b/i, /\bapple\s*watch\b/i], icon: siApple },
  { id: "tvos", label: "tvOS", patterns: [/\btvos\b/i, /\bapple\s*tv\b/i], icon: siApple },
  { id: "visionos", label: "visionOS", patterns: [/\bvisionos\b/i, /\bvision\s*pro\b/i], icon: siApple },
  { id: "android", label: "Android", patterns: [/\bandroid\b/i, /\bpixel\b/i, /\bgrapheneos\b/i, /\blineageos\b/i, /\bcalyxos\b/i, /\bwear\s*os\b/i, /\bfire\s*os\b/i], icon: siAndroid },
  { id: "chromeos", label: "ChromeOS", patterns: [/\bchrome\s*os(?:\s*flex)?\b/i, /\bchromebook\b/i], icon: siGooglechrome },
  { id: "harmonyos", label: "HarmonyOS", patterns: [/\bharmony\s*os\b/i, /\bopenharmony\b/i], icon: siHuawei },
  { id: "hyperos", label: "HyperOS", patterns: [/\bhyper\s*os\b/i], icon: siXiaomi },
  { id: "ubuntu", label: "Ubuntu", patterns: [/\bubuntu(?:\s*(?:desktop|server|studio|touch))?\b/i, /\bkubuntu\b/i, /\bxubuntu\b/i, /\blubuntu\b/i], icon: siUbuntu },
  { id: "mint", label: "Linux Mint", patterns: [/\b(?:linux\s*)?mint\b/i], icon: siLinuxmint },
  { id: "debian", label: "Debian", patterns: [/\bdebian\b/i], icon: siDebian },
  { id: "fedora", label: "Fedora", patterns: [/\bfedora(?:\s*(?:workstation|silverblue|kinoite|coreos))?\b/i, /\bnobara\b/i, /\bbazzite\b/i], icon: siFedora },
  { id: "arch", label: "Arch Linux", patterns: [/\barch\s*linux\b/i, /\barch\b/i, /\bblackarch\b/i, /\bcachyos\b/i], icon: siArchlinux },
  { id: "manjaro", label: "Manjaro", patterns: [/\bmanjaro\b/i], icon: siManjaro },
  { id: "popos", label: "Pop!_OS", patterns: [/\bpop!?_?os\b/i], icon: siPopos },
  { id: "zorin", label: "Zorin OS", patterns: [/\bzorin\b/i], icon: siZorin },
  { id: "elementary", label: "elementary OS", patterns: [/\belementary\b/i], icon: siElementary },
  { id: "opensuse", label: "openSUSE", patterns: [/\bopensuse\b/i, /\bsles\b/i, /\btumbleweed\b/i], icon: siOpensuse },
  { id: "endeavouros", label: "EndeavourOS", patterns: [/\bendeavour\s*os\b/i], icon: siEndeavouros },
  { id: "mxlinux", label: "MX Linux", patterns: [/\bmx\s*linux\b/i], icon: siMxlinux },
  { id: "garuda", label: "Garuda Linux", patterns: [/\bgaruda\b/i], icon: siGarudalinux },
  { id: "solus", label: "Solus", patterns: [/\bsolus\b/i], icon: siSolus },
  { id: "void", label: "Void Linux", patterns: [/\bvoid\s*linux\b/i], icon: siVoidlinux },
  { id: "gentoo", label: "Gentoo", patterns: [/\bgentoo\b/i], icon: siGentoo },
  { id: "slackware", label: "Slackware", patterns: [/\bslackware\b/i], icon: siSlackware },
  { id: "kdeneon", label: "KDE neon", patterns: [/\bkde\s*neon\b/i], icon: siKde },
  { id: "rhel", label: "Red Hat Enterprise Linux", patterns: [/\brhel\b/i, /\bred\s*hat\b/i], icon: siRedhat },
  { id: "rocky", label: "Rocky Linux", patterns: [/\brocky(?:\s*linux)?\b/i], icon: siRockylinux },
  { id: "alma", label: "AlmaLinux", patterns: [/\balma(?:\s*linux)?\b/i], icon: siAlmalinux },
  { id: "centos", label: "CentOS", patterns: [/\bcentos\b/i], icon: siCentos },
  { id: "alpine", label: "Alpine Linux", patterns: [/\balpine\b/i], icon: siAlpinelinux },
  { id: "nixos", label: "NixOS", patterns: [/\bnixos\b/i], icon: siNixos },
  { id: "steamos", label: "SteamOS", patterns: [/\bsteamos\b/i, /\bsteam\s*deck\b/i, /\bchimeraos\b/i], icon: siSteam },
  { id: "kali", label: "Kali Linux", patterns: [/\bkali\b/i], icon: siKalilinux },
  { id: "tails", label: "Tails", patterns: [/\btails\b/i], icon: siTails },
  { id: "qubes", label: "Qubes OS", patterns: [/\bqubes\b/i], icon: siQubesos },
  { id: "freebsd", label: "FreeBSD", patterns: [/\bfreebsd\b/i, /\bghostbsd\b/i], icon: siFreebsd },
  { id: "openbsd", label: "OpenBSD", patterns: [/\bopenbsd\b/i], icon: siOpenbsd },
  { id: "netbsd", label: "NetBSD", patterns: [/\bnetbsd\b/i], icon: siNetbsd },
  { id: "proxmox", label: "Proxmox VE", patterns: [/\bproxmox\b/i], icon: siProxmox },
  { id: "truenas", label: "TrueNAS", patterns: [/\btruenas\b/i], icon: siTruenas },
  { id: "unraid", label: "Unraid", patterns: [/\bunraid\b/i], icon: siUnraid },
  { id: "synology", label: "Synology DSM", patterns: [/\bsynology\b/i], icon: siSynology },
  { id: "opnsense", label: "OPNsense", patterns: [/\bopnsense\b/i], icon: siOpnsense },
  { id: "pfsense", label: "pfSense", patterns: [/\bpfsense\b/i], icon: siPfsense },
  { id: "openwrt", label: "OpenWrt", patterns: [/\bopenwrt\b/i], icon: siOpenwrt },
  { id: "raspi", label: "Raspberry Pi OS", patterns: [/\brasp(?:berry)?\s*pi\b/i, /\braspbian\b/i, /\barmbian\b/i], icon: siRaspberrypi },
  { id: "windows", label: "Windows", patterns: [/\bwindows\b/i, /\bwin(?:32|64)?\b/i, /\bsurface\b/i], kind: "windows", color: "#0078D4" },
  { id: "linux", label: "Linux", patterns: [/\blinux\b/i, /\bdevbox\b/i, /\bwsl\b/i, /\bparrot\b/i, /\bwhonix\b/i, /\btalos\b/i, /\bbottlerocket\b/i, /\bflatcar\b/i, /\bvanilla\s*os\b/i, /\boracle\s*linux\b/i, /\bamazon\s*linux\b/i, /\bclear\s*linux\b/i], icon: siLinux },
];

// 2) Web Browsers (fallback when no OS matched)
const BROWSER_PLATFORMS: PlatformEntry[] = [
  { id: "edge", label: "Microsoft Edge", patterns: [/\bedge\b/i, /\bedg\b/i], kind: "edge", color: "#0078D7" },
  { id: "safari", label: "Apple Safari", patterns: [/\bsafari\b/i], icon: siSafari },
  { id: "chrome", label: "Google Chrome", patterns: [/\bchrome\b/i, /\bchromium\b/i, /\bungoogled\b/i, /\bcromite\b/i, /\bheadless\b/i, /\bplaywright\b/i], icon: siGooglechrome },
  { id: "firefox", label: "Mozilla Firefox", patterns: [/\bfirefox\b/i, /\blibrewolf\b/i, /\bwaterfox\b/i, /\bfloorp\b/i, /\bzen\s*browser\b/i], icon: siFirefoxbrowser ?? siFirefox },
  { id: "operagx", label: "Opera GX", patterns: [/\bopera\s*gx\b/i], icon: siOperagx },
  { id: "opera", label: "Opera", patterns: [/\bopera\b/i], icon: siOpera },
  { id: "brave", label: "Brave", patterns: [/\bbrave\b/i], icon: siBrave },
  { id: "vivaldi", label: "Vivaldi", patterns: [/\bvivaldi\b/i], icon: siVivaldi },
  { id: "tor", label: "Tor Browser", patterns: [/\btor(?:\s*browser)?\b/i, /\bmullvad\b/i], icon: siTorbrowser },
  { id: "duckduckgo", label: "DuckDuckGo", patterns: [/\bduckduckgo\b/i], icon: siDuckduckgo },
  { id: "arc", label: "Arc Browser", patterns: [/\barc\b/i], icon: siArc },
  { id: "samsung-browser", label: "Samsung Internet", patterns: [/\bsamsung\b/i], icon: siSamsung },
  { id: "xiaomi-browser", label: "Mi Browser", patterns: [/\bmi\s*browser\b/i, /\bxiaomi\b/i], icon: siXiaomi },
  { id: "huawei-browser", label: "Huawei Browser", patterns: [/\bhuawei\b/i], icon: siHuawei },
];

export function detectDevicePlatform(source: string): PlatformEntry | null {
  for (const entry of OS_PLATFORMS) {
    if (entry.patterns.some((re) => re.test(source))) return entry;
  }
  for (const entry of BROWSER_PLATFORMS) {
    if (entry.patterns.some((re) => re.test(source))) return entry;
  }
  return null;
}

export function DeviceOsIcon({
  os,
  deviceName = "",
  className = "w-4 h-4",
}: {
  os?: string | null;
  deviceName?: string;
  className?: string;
}) {
  // Prefer persisted real OS/browser; only fall back to deviceName for legacy devices without `os`.
  const source = os && os.trim() ? os.trim() : deviceName;
  const match = detectDevicePlatform(source);
  if (!match) return <Laptop className={className} />;

  if (match.kind === "windows") {
    return (
      <span title={match.label} className="inline-flex items-center justify-center">
        <IconBrandWindows className={className} style={{ color: match.color }} aria-hidden="true" />
      </span>
    );
  }
  if (match.kind === "edge") {
    return (
      <span title={match.label} className="inline-flex items-center justify-center">
        <IconBrandEdge className={className} style={{ color: match.color }} aria-hidden="true" />
      </span>
    );
  }
  if (match.icon) {
    const rgb = match.icon.hex.match(/.{2}/g)?.map((part) => parseInt(part, 16)) ?? [0, 0, 0];
    const luminance = 0.2126 * rgb[0]! + 0.7152 * rgb[1]! + 0.0722 * rgb[2]!;
    return (
      <span
        title={match.label}
        className="inline-flex h-full w-full items-center justify-center rounded-lg p-1.5"
        style={{ backgroundColor: luminance < 62 ? "#E8EEF2" : "#182028" }}
      >
        <svg
          aria-hidden="true"
          viewBox="0 0 24 24"
          className={className}
          style={{ color: `#${match.icon.hex}` }}
          fill="currentColor"
        >
          <path d={match.icon.path} />
        </svg>
      </span>
    );
  }
  return <Laptop className={className} />;
}
