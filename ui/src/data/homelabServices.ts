/**
 * Apps people run at home or on their own server. Each has its own address, so it cannot be a built-in service:
 * picking one fills in a custom service and only leaves the address to type.
 * Header and prefix were checked against each project's documentation or source code in December 2026.
 */
export interface HomelabService {
  name: string;
  header: string;
  prefix: string;
  /** Where the project explains its keys. */
  url?: string;
  hint?: string;
}

/** Keyed by id in serviceBrands.json. Ids are stored with people's services: never reuse or renumber them. */
export const homelabServices: Record<string, HomelabService> = {
  "brand-1001": { name: "Immich", header: "x-api-key", prefix: "", url: "https://docs.immich.app/features/command-line-interface#obtain-the-api-key" },
  "brand-1002": { name: "Jellyfin", header: "Authorization", prefix: "MediaBrowser Token=", url: "https://jellyfin.org/docs/", hint: "Make a key in the Jellyfin dashboard, under API Keys." },
  "brand-1003": { name: "Emby", header: "X-Emby-Token", prefix: "", url: "https://dev.emby.media/doc/restapi/API-Key-Authentication.html" },
  "brand-1004": { name: "Plex Media Server", header: "X-Plex-Token", prefix: "", url: "https://support.plex.tv/articles/204059436-finding-an-authentication-token-x-plex-token/" },
  "brand-1005": { name: "Sonarr", header: "X-Api-Key", prefix: "", url: "https://wiki.servarr.com/sonarr/settings#security" },
  "brand-1006": { name: "Radarr", header: "X-Api-Key", prefix: "", url: "https://wiki.servarr.com/radarr/settings#security" },
  "brand-1007": { name: "Lidarr", header: "X-Api-Key", prefix: "", url: "https://wiki.servarr.com/lidarr/settings#security" },
  "brand-1008": { name: "Prowlarr", header: "X-Api-Key", prefix: "", url: "https://wiki.servarr.com/prowlarr/settings#security" },
  "brand-1009": { name: "Bazarr", header: "X-API-KEY", prefix: "" },
  "brand-1010": { name: "Seerr (Overseerr, Jellyseerr)", header: "X-Api-Key", prefix: "", url: "https://docs.seerr.dev/using-seerr/settings/general" },
  "brand-1011": { name: "Audiobookshelf", header: "Authorization", prefix: "Bearer ", url: "https://www.audiobookshelf.org/guides/api-keys" },
  "brand-1012": { name: "Kavita", header: "x-api-key", prefix: "", url: "https://wiki.kavitareader.com/guides/api/" },
  "brand-1013": { name: "Komga", header: "X-API-Key", prefix: "", url: "https://komga.org/docs/" },
  "brand-1014": { name: "Tdarr", header: "x-api-key", prefix: "", url: "https://docs.tdarr.io/docs/api" },
  "brand-1015": { name: "Jellystat", header: "x-api-token", prefix: "" },
  "brand-1016": { name: "Wizarr", header: "X-API-Key", prefix: "", url: "https://docs.wizarr.dev/" },
  "brand-1017": { name: "Home Assistant", header: "Authorization", prefix: "Bearer ", url: "https://www.home-assistant.io/docs/authentication/", hint: "Use a long-lived access token from your profile page." },
  "brand-1018": { name: "Paperless-ngx", header: "Authorization", prefix: "Token ", url: "https://docs.paperless-ngx.com/api/" },
  "brand-1019": { name: "Mealie", header: "Authorization", prefix: "Bearer ", url: "https://docs.mealie.io/documentation/getting-started/api-usage/" },
  "brand-1020": { name: "Tandoor Recipes", header: "Authorization", prefix: "Bearer ", url: "https://docs.tandoor.dev/" },
  "brand-1021": { name: "Grocy", header: "GROCY-API-KEY", prefix: "", url: "https://grocy.info/" },
  "brand-1022": { name: "Homebox", header: "Authorization", prefix: "Bearer ", url: "https://homebox.software/en/" },
  "brand-1023": { name: "Donetick", header: "secretkey", prefix: "", url: "https://docs.donetick.com/advance-settings/access-token" },
  "brand-1024": { name: "Vikunja", header: "Authorization", prefix: "Bearer ", url: "https://vikunja.io/docs/api-documentation/" },
  "brand-1025": { name: "Linkwarden", header: "Authorization", prefix: "Bearer ", url: "https://docs.linkwarden.app/api/api-introduction" },
  "brand-1026": { name: "Karakeep (Hoarder)", header: "Authorization", prefix: "Bearer ", url: "https://docs.karakeep.app/api/karakeep-api" },
  "brand-1027": { name: "linkding", header: "Authorization", prefix: "Token ", url: "https://linkding.link/api/" },
  "brand-1028": { name: "Miniflux", header: "X-Auth-Token", prefix: "", url: "https://miniflux.app/docs/api.html" },
  "brand-1029": { name: "Memos", header: "Authorization", prefix: "Bearer ", url: "https://usememos.com/docs/api" },
  "brand-1030": { name: "BookStack", header: "Authorization", prefix: "Token ", url: "https://demo.bookstackapp.com/api/docs", hint: "Paste the token ID and the token secret with a colon between them." },
  "brand-1031": { name: "Wiki.js", header: "Authorization", prefix: "Bearer ", url: "https://docs.requarks.io/dev/api" },
  "brand-1032": { name: "Outline", header: "Authorization", prefix: "Bearer ", url: "https://www.getoutline.com/developers" },
  "brand-1033": { name: "Firefly III", header: "Authorization", prefix: "Bearer ", url: "https://docs.firefly-iii.org/how-to/firefly-iii/features/api/" },
  "brand-1034": { name: "Invoice Ninja", header: "X-API-TOKEN", prefix: "", url: "https://api-docs.invoicing.co/" },
  "brand-1035": { name: "Kimai", header: "Authorization", prefix: "Bearer ", url: "https://www.kimai.org/documentation/rest-api.html" },
  "brand-1036": { name: "Dawarich", header: "Authorization", prefix: "Bearer ", url: "https://dawarich.app/docs/" },
  "brand-1037": { name: "PhotoPrism", header: "Authorization", prefix: "Bearer ", url: "https://docs.photoprism.app/developer-guide/api/auth/" },
  "brand-1038": { name: "Unraid", header: "x-api-key", prefix: "", url: "https://docs.unraid.net/API/how-to-use-the-api/" },
  "brand-1039": { name: "TrueNAS", header: "Authorization", prefix: "Bearer ", url: "https://www.truenas.com/docs/scale/25.10/gettingstarted/versionnotes/", hint: "TrueNAS is removing this kind of API. It is planned to stop working in version 27." },
  "brand-1040": { name: "Coolify", header: "Authorization", prefix: "Bearer ", url: "https://coolify.io/docs/api-reference/authorization" },
  "brand-1041": { name: "Dokploy", header: "x-api-key", prefix: "", url: "https://docs.dokploy.com/docs/api" },
  "brand-1042": { name: "Semaphore UI", header: "Authorization", prefix: "Bearer ", url: "https://docs.semaphoreui.com/administration-guide/api/" },
  "brand-1043": { name: "Syncthing", header: "X-API-Key", prefix: "", url: "https://docs.syncthing.net/dev/rest.html" },
  "brand-1044": { name: "authentik", header: "Authorization", prefix: "Bearer ", url: "https://docs.goauthentik.io/" },
  "brand-1045": { name: "Pocket ID", header: "X-API-Key", prefix: "", url: "https://pocket-id.org/docs/api" },
  "brand-1046": { name: "Pangolin", header: "Authorization", prefix: "Bearer ", url: "https://docs.pangolin.net/manage/integration-api" },
  "brand-1047": { name: "Headscale", header: "Authorization", prefix: "Bearer ", url: "https://headscale.net/stable/ref/api/" },
  "brand-1048": { name: "Technitium DNS", header: "Authorization", prefix: "Bearer ", url: "https://github.com/TechnitiumSoftware/DnsServer/blob/master/APIDOCS.md", hint: "Works from version 15." },
  "brand-1049": { name: "PowerDNS", header: "X-API-Key", prefix: "", url: "https://doc.powerdns.com/authoritative/http-api/index.html" },
  "brand-1050": { name: "NetBox", header: "Authorization", prefix: "Bearer ", url: "https://netboxlabs.com/docs/netbox/integrations/rest-api/", hint: "Paste a v2 token, which starts with nbt_." },
  "brand-1051": { name: "Snipe-IT", header: "Authorization", prefix: "Bearer ", url: "https://snipe-it.readme.io/reference/api-overview" },
  "brand-1052": { name: "NetAlertX", header: "Authorization", prefix: "Bearer ", url: "https://docs.netalertx.com/API/" },
  "brand-1053": { name: "Zabbix", header: "Authorization", prefix: "Bearer ", url: "https://www.zabbix.com/documentation/current/en/manual/api" },
  "brand-1054": { name: "Healthchecks", header: "X-Api-Key", prefix: "", url: "https://healthchecks.io/docs/api/" },
  "brand-1055": { name: "Speedtest Tracker", header: "Authorization", prefix: "Bearer ", url: "https://docs.speedtest-tracker.dev/api/authorization" },
  "brand-1056": { name: "changedetection.io", header: "x-api-key", prefix: "", url: "https://changedetection.io/docs/api_v1/index.html" },
  "brand-1057": { name: "Gotify", header: "X-Gotify-Key", prefix: "", url: "https://gotify.net/docs/pushmsg", hint: "To send messages, use an app token. To manage Gotify, use a client token." },
  "brand-1058": { name: "ntfy", header: "Authorization", prefix: "Bearer ", url: "https://docs.ntfy.sh/config/#access-tokens" },
  "brand-1059": { name: "n8n", header: "X-N8N-API-KEY", prefix: "", url: "https://docs.n8n.io/api/authentication/" },
  "brand-1060": { name: "Open WebUI", header: "Authorization", prefix: "Bearer ", url: "https://docs.openwebui.com/" },
  "brand-1061": { name: "Gitea", header: "Authorization", prefix: "token ", url: "https://docs.gitea.com/development/api-usage" },
  "brand-1062": { name: "Forgejo", header: "Authorization", prefix: "token ", url: "https://forgejo.org/docs/latest/user/api-usage/" },
  "brand-1063": { name: "NocoDB", header: "xc-token", prefix: "", url: "https://nocodb.com/docs/product-docs/account-settings/api-tokens" },
  "brand-1064": { name: "Baserow", header: "Authorization", prefix: "Token ", url: "https://baserow.io/user-docs/personal-api-tokens" },
  "brand-1065": { name: "listmonk", header: "Authorization", prefix: "token ", url: "https://listmonk.app/docs/apis/apis/", hint: "Paste the API user name and its token with a colon between them." },
  "brand-1066": { name: "Shlink", header: "X-Api-Key", prefix: "", url: "https://shlink.io/documentation/api-docs/authentication/" },
  "brand-1067": { name: "OctoPrint", header: "X-Api-Key", prefix: "", url: "https://docs.octoprint.org/en/main/api/general.html" },
  "brand-1068": { name: "Klipper (Moonraker)", header: "X-Api-Key", prefix: "", url: "https://moonraker.readthedocs.io/en/latest/external_api/authorization/" },
  "brand-0342": { name: "Proxmox VE", header: "Authorization", prefix: "PVEAPIToken=", url: "https://pve.proxmox.com/wiki/Proxmox_VE_API", hint: "Paste it as user@realm!token-name=secret." },
  "brand-0435": { name: "Portainer", header: "X-API-Key", prefix: "", url: "https://docs.portainer.io/api/access" },
  "brand-0407": { name: "GitLab", header: "PRIVATE-TOKEN", prefix: "", url: "https://docs.gitlab.com/user/profile/personal_access_tokens/" },
  "brand-0420": { name: "Grafana", header: "Authorization", prefix: "Bearer ", url: "https://grafana.com/docs/grafana/latest/administration/service-accounts/", hint: "Use a service account token." },
  "brand-0606": { name: "Directus", header: "Authorization", prefix: "Bearer ", url: "https://directus.io/docs/api" },
  "brand-0514": { name: "Meilisearch", header: "Authorization", prefix: "Bearer ", url: "https://www.meilisearch.com/docs/learn/security/basic_security" },
  "brand-0515": { name: "Qdrant", header: "api-key", prefix: "", url: "https://qdrant.tech/documentation/guides/security/" },
  "brand-0354": { name: "HashiCorp Vault", header: "X-Vault-Token", prefix: "", url: "https://developer.hashicorp.com/vault/docs/concepts/tokens" },
};

/** Older combined entries in the directory that these replace. */
export const replacedBrandIds = new Set(["brand-0424", "brand-0491"]);

/** "Paperless-ngx" becomes "https://paperless-ngx.example.com". */
export function exampleAddress(name: string): string {
  return `https://${name.split(" (")[0]!.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}.example.com`;
}
