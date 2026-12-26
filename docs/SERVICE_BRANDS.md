# Service brand marks

The searchable directory in `ui/src/data/serviceBrands.json` is based on the user supplied 1,000 service list. SVG and PNG marks are bundled under `ui/public/service-logos/`; no logo host is called by the app at runtime.

The bundled marks were matched from [Simple Icons](https://simpleicons.org/) and [Iconify's Logos set](https://icon-sets.iconify.design/logos/), both distributed as CC0; [theSVG](https://thesvg.org/) contributes additional marks, with each per-logo license recorded in the directory; and a few marks were fetched from [LogoAPI](https://github.com/logoapi/logo-api). LogoAPI documents CC0 for its bundled logos. The theSVG MIT notice is included in `THESVG_LICENSE.txt`. Brand marks remain their respective owners' trademarks and identify services without implying endorsement.

All entries of the original 1,000 have a bundled mark. The additional 377 PNGs use vendor site icons, including parent brands and a representative vendor for grouped listings. Height uses the [Raycast extension icon](https://github.com/raycast/extensions/tree/main/extensions/height/assets). Source domains are listed in [service-icon-sources.csv](service-icon-sources.csv).

Built-in services without a directory entry of their own use Simple Icons marks from the `simple-icons` package or a vendor site icon named after the service id, also listed in the CSV.

Entries from `brand-1001` on are homelab and self-hosted services. Their marks come from the `simple-icons` package (CC0); services without one there show their initials. How each service expects its key is in `ui/src/data/homelabServices.ts`.
