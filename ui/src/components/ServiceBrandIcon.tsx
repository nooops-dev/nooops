import { useEffect, useState } from "react";
import {
  siFacebook,
  siInstagram,
  siThreads,
  siTumblr,
  siBuffer,
  siDevdotto,
  siPatreon,
  siFreepik,
  siCalendly,
  siCaldotcom,
  siTopdotgg,
  siBoardgamegeek,
  siRetroachievements,
  siGooglefonts,
  siMinimax,
  siOpenai,
  siPexels,
  siElevenlabs,
  siResend,
  siStripe,
  siCloudflare,
  siGithub,
  siGoogle,
  siGooglemaps,
  siItchdotio,
  siIgdb,
  siRoblox,
  siModrinth,
  siCurseforge,
  siNexusmods,
  siPubg,
  siBungie,
  siFaceit,
  siStartdotgg,
  siLichess,
  siLastdotfm,
  siDiscogs,
  siGenius,
  siTrakt,
  siUnsplash,
  siPixabay,
  siFlickr,
  siGiphy,
  siCrowdin,
  siFishaudio,
} from "simple-icons";
import type { SimpleIcon } from "simple-icons";
import serviceBrands from "../data/serviceBrands.json";
import { KeyRound } from "./icons.js";

const brands = new Map(serviceBrands.map((brand) => [brand.id, brand]));
const builtinBrandIds: Record<string, string> = {
  openai: "brand-0001", deepseek: "brand-0021", tavily: "brand-0014",
  elevenlabs: "brand-0008", resend: "brand-0178", stripe: "brand-0076", cloudflare: "brand-0250",
  "cloudflare-rw": "brand-0250", github: "brand-0406", "github-rw": "brand-0406",
  geocoding: "brand-0841", gsc: "brand-0547",
  steam: "brand-0930", twitch: "brand-0905", discord: "brand-0183", youtube: "brand-0898",
  vimeo: "brand-0907", tmdb: "brand-0926", watchmode: "brand-0928", runway: "brand-0040",
  luma: "brand-0041", heygen: "brand-0043", synthesia: "brand-0044", replicate: "brand-0011",
  stability: "brand-0012", assemblyai: "brand-0010", deepgram: "brand-0009", gumroad: "brand-0105",
  "bunny-stream": "brand-0330", omdb: "brand-0927", creatomate: "brand-0627",
  "anthropic": "brand-0002",
  "gemini": "brand-0003",
  "huggingface": "brand-0004",
  "huggingface-inference": "brand-0004",
  "openrouter": "brand-0005",
  "mistral": "brand-0007",
  "perplexity": "brand-0015",
  "groq": "brand-0016",
  "xai": "brand-0022",
  "fal": "brand-0031",
  "ideogram": "brand-0036",
  "flux": "brand-0037",
  "recraft": "brand-0038",
  "leonardo": "brand-0039",
  "cartesia": "brand-0046",
  "lemonsqueezy": "brand-0103",
  "whatsapp": "brand-0185",
  "kit": "brand-0211",
  "beehiiv": "brand-0212",
  "notion": "brand-0568",
  "airtable": "brand-0569",
  "webflow": "brand-0580",
  "typeform": "brand-0581",
  "figma": "brand-0624",
  "bitly": "brand-0639",
  "meta-ads": "brand-0686",
  "etsy": "brand-0741",
  "sketchfab": "brand-0891",
  "x-twitter": "brand-0899",
  "linkedin": "brand-0902",
  "pinterest": "brand-0904",
  "riot-americas": "brand-0931",
  "riot-europe": "brand-0931",
  "riot-asia": "brand-0931",
  "speechmatics": "brand-0049",
  "rev-ai": "brand-0050",
  "gladia": "brand-0051",
  "lemonfox": "brand-0052",
  "fireflies": "brand-0619",
  "recall-ai": "brand-0620",
  "murf": "brand-0048",
  "d-id": "brand-0045",
  "vapi": "brand-0224",
  "retell": "brand-0226",
  "bland": "brand-0225",
  "telnyx": "brand-0192",
  "daily": "brand-0313",
  "deepl": "brand-0632",
  "google-translate": "brand-0276",
  "together": "brand-0017",
  "fireworks": "brand-0018",
  "cerebras": "brand-0019",
  "sambanova": "brand-0020",
  "cohere": "brand-0006",
  "baseten": "brand-0034",
  "voyage": "brand-0028",
  "jina": "brand-0029",
  "deepl-free": "brand-0632",
};
const builtinLogos: Record<string, { src: string; bg: string }> = {
  stitch: { src: "/service-logos/stitch.png", bg: "#060F16" },
  steamgriddb: { src: "/service-logos/steamgriddb.png", bg: "#182028" },
  isthereanydeal: { src: "/service-logos/isthereanydeal.png", bg: "#182028" },
  hypixel: { src: "/service-logos/hypixel.png", bg: "#182028" },
  listenbrainz: { src: "/service-logos/listenbrainz.png", bg: "#182028" },
  freesound: { src: "/service-logos/freesound.png", bg: "#182028" },
  jamendo: { src: "/service-logos/jamendo.png", bg: "#182028" },
  setlistfm: { src: "/service-logos/setlistfm.png", bg: "#182028" },
  fanart: { src: "/service-logos/fanart.png", bg: "#182028" },
  shotstack: { src: "/service-logos/shotstack.png", bg: "#182028" },
};

const marks: Record<string, SimpleIcon> = {
  openai: siOpenai,
  pexels: siPexels,
  elevenlabs: siElevenlabs,
  resend: siResend,
  stripe: siStripe,
  cloudflare: siCloudflare,
  "cloudflare-rw": siCloudflare,
  github: siGithub,
  "github-rw": siGithub,
  geocoding: siGooglemaps,
  pagespeed: siGoogle,
  gsc: siGoogle,
  "itch-io": siItchdotio,
  igdb: siIgdb,
  roblox: siRoblox,
  modrinth: siModrinth,
  curseforge: siCurseforge,
  nexusmods: siNexusmods,
  pubg: siPubg,
  bungie: siBungie,
  faceit: siFaceit,
  startgg: siStartdotgg,
  lichess: siLichess,
  lastfm: siLastdotfm,
  discogs: siDiscogs,
  genius: siGenius,
  trakt: siTrakt,
  unsplash: siUnsplash,
  pixabay: siPixabay,
  flickr: siFlickr,
  giphy: siGiphy,
  "facebook": siFacebook,
  "instagram": siInstagram,
  "threads": siThreads,
  "tumblr": siTumblr,
  "buffer": siBuffer,
  "devto": siDevdotto,
  "patreon": siPatreon,
  "magnific": siFreepik,
  "calendly": siCalendly,
  "cal-com": siCaldotcom,
  "topgg": siTopdotgg,
  "boardgamegeek": siBoardgamegeek,
  "retroachievements": siRetroachievements,
  "minecraft-uploads": siCurseforge,
  "google-fonts": siGooglefonts,
  "minimax": siMinimax,
  "crowdin": siCrowdin,
  "fish-audio": siFishaudio,
};

const SAFE_CUSTOM_ICON_RE = /^data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/;

export function ServiceBrandIcon({ serviceId, brandId, brandName, customIcon, className = "h-4 w-4" }: {
  serviceId: string;
  brandId?: string | null;
  brandName?: string;
  customIcon?: string | null;
  className?: string;
}) {
  const [imgFailed, setImgFailed] = useState(false);
  useEffect(() => {
    setImgFailed(false);
  }, [serviceId, brandId, customIcon]);
  const selectedBrand = brandId ? brands.get(brandId) : undefined;
  const builtinBrand = brands.get(builtinBrandIds[serviceId.toLowerCase()] ?? "");
  const directoryBrand = selectedBrand ?? builtinBrand;
  const normalizedName = (brandName ?? "").trim().toLowerCase();
  const builtinLogo = builtinLogos[serviceId.toLowerCase()] ?? (normalizedName === "google stitch" ? builtinLogos.stitch : undefined);
  const background = directoryBrand?.logo_background ?? builtinLogo?.bg ?? "#182028";
  const safeCustomIcon =
    typeof customIcon === "string" && SAFE_CUSTOM_ICON_RE.test(customIcon) ? customIcon : null;
  if (safeCustomIcon && !imgFailed) {
    return (
      <img
        src={safeCustomIcon}
        alt=""
        onError={() => setImgFailed(true)}
        className={`${className} rounded object-contain p-0.5`}
        style={{ backgroundColor: background }}
      />
    );
  }
  if ((directoryBrand?.logo || builtinLogo) && !imgFailed) {
    return (
      <img
        src={directoryBrand?.logo ?? builtinLogo!.src}
        alt=""
        loading="lazy"
        onError={() => setImgFailed(true)}
        className={`${className} rounded object-contain p-0.5`}
        style={{ backgroundColor: background }}
      />
    );
  }
  const initialsFor = (label: string) => label.replace(/\s+API$/i, "").split(/[^A-Za-z0-9]+/).filter(Boolean).slice(0, 2).map((part) => part[0]?.toUpperCase()).join("") || "API";
  const mark = marks[serviceId.toLowerCase()];
  if (mark) {
    const rgb = mark.hex.match(/.{2}/g)?.map((part) => parseInt(part, 16)) ?? [0, 0, 0];
    const luminance = 0.2126 * rgb[0]! + 0.7152 * rgb[1]! + 0.0722 * rgb[2]!;
    return <svg aria-hidden="true" className={`${className} rounded p-1`} viewBox="0 0 24 24" style={{ color: `#${mark.hex}`, backgroundColor: luminance < 62 ? "#E8EEF2" : "#182028" }} fill="currentColor"><path d={mark.path} /></svg>;
  }
  if (selectedBrand) return <span aria-hidden="true" className={`${className} inline-flex shrink-0 items-center justify-center rounded text-[9px] font-semibold leading-none text-[#4BE277]`} style={{ backgroundColor: "#182028" }}>{initialsFor(selectedBrand.name)}</span>;
  if (brandName) return <span aria-hidden="true" className={`${className} inline-flex shrink-0 items-center justify-center rounded bg-[#182028] text-[9px] font-semibold leading-none text-[#4BE277]`}>{initialsFor(brandName)}</span>;
  return <KeyRound className={className} />;
}
