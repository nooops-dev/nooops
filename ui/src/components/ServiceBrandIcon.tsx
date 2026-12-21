import { useEffect, useState } from "react";
import {
  siOpenai,
  siPexels,
  siElevenlabs,
  siResend,
  siStripe,
  siCloudflare,
  siGithub,
  siGoogle,
  siGooglemaps,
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
};
const builtinLogos: Record<string, { src: string; bg: string }> = {
  stitch: { src: "/service-logos/stitch.png", bg: "#060F16" },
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
