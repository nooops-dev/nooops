import { useEffect, useState } from "react";
import QRCode from "qrcode";

export function QrCode({ value, size = 164 }: { value: string; size?: number }) {
  const [src, setSrc] = useState<string>("");

  useEffect(() => {
    let cancelled = false;
    QRCode.toDataURL(value, {
      width: size,
      margin: 1,
      color: { dark: "#060F16", light: "#FFFFFF" },
    })
      .then((url) => {
        if (!cancelled) setSrc(url);
      })
      .catch(() => {
        if (!cancelled) setSrc("");
      });
    return () => {
      cancelled = true;
    };
  }, [value, size]);

  if (!src) return null;
  return (
    <div className="bg-white p-2 rounded-lg w-fit mx-auto shadow-sm">
      <img src={src} alt="Authenticator QR code" width={size} height={size} className="block rounded-sm" />
    </div>
  );
}
