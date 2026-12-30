import type { FastifyRequest } from 'fastify';
import type { Config } from '../config.ts';

/**
 * Country from an explicitly configured edge header (DNB_GEO_HEADER), else from the operator's country file (DNB_GEO_DB,
 * services/countryFile.ts), else a demo override. With a header the file isn't asked: DNB may only see the edge's address.
 * The header must be set *and overwritten* by your edge (CDN/ingress); it is never trusted by
 * default, even behind a proxy, because most ingresses pass client headers through unchanged.
 */
export function countryOf(
  config: Pick<Config, 'geoHeader' | 'demoMode'>,
  req: FastifyRequest,
  countries?: { ready: boolean; countryOf(ip: string): string | undefined },
): string | undefined {
  if (config.geoHeader) {
    const h = req.headers[config.geoHeader];
    if (typeof h === 'string' && /^[A-Z]{2}$/i.test(h)) return h.toUpperCase();
  } else if (countries?.ready) {
    const c = countries.countryOf(req.clientIp);
    if (c) return c;
  }
  if (config.demoMode) {
    const c = req.cookies.dnb_demo_country;
    if (c && /^[A-Z]{2}$/.test(c)) return c;
  }
  return undefined;
}

/** Roughly the middle of each country (latitude, longitude) and, for large ones, how far its cities are from there in km. Only for "could anyone travel that fast?". */
const PLACES = `AD 42 1|AE 24 54|AF 34 66|AG 17 -62|AI 18 -63|AL 41 20|AM 40 45|AO -12 18 900|AR -35 -65 1900|AS -14 -170|AT 47 14|AU -25 134 2200|AW 12 -70|AX 60 20|AZ 40 48|BA 44 18|BB 13 -59|BD 24 90|BE 51 5|BF 12 -2|BG 43 25|BH 26 51|BI -3 30|BJ 9 2|BL 18 -63|BM 32 -65|BN 4 115|BO -17 -65 800|BQ 12 -68|BR -10 -55 2500|BS 24 -76|BT 27 90|BW -22 24|BY 53 28|BZ 17 -89|CA 56 -96 3200|CD -3 24 1200|CF 7 21|CG -1 15|CH 47 8|CI 8 -6|CK -21 -160|CL -33 -71 2200|CM 6 12|CN 35 104 2600|CO 4 -73 800|CR 10 -84|CU 22 -79|CV 16 -24|CW 12 -69|CY 35 33|CZ 50 15|DE 51 10|DJ 12 43|DK 56 10|DM 15 -61|DO 19 -70|DZ 32 3 900|EC -1 -79 1200|EE 59 26|EG 27 30 700|EH 25 -13|ER 15 39|ES 39 -4 1800|ET 9 39 700|FI 64 26 600|FJ -18 178|FK -52 -59|FM 7 158 1200|FO 62 -7|FR 47 2 600|GA -1 12|GB 54 -2 600|GD 12 -62|GE 42 43|GF 4 -53|GG 49 -3|GH 8 -1|GI 36 -5|GL 68 -45 1200|GM 13 -15|GN 10 -11|GP 16 -61|GQ 2 10|GR 39 22|GT 15 -90|GU 13 145|GW 12 -15|GY 5 -59|HK 22 114|HN 15 -87|HR 45 16|HT 19 -72|HU 47 19|ID -3 118 2600|IE 53 -8|IL 31 35|IM 54 -4|IN 22 79 1700|IQ 33 44|IR 32 53 900|IS 65 -18|IT 42 12 700|JE 49 -2|JM 18 -77|JO 31 36|JP 36 138 1500|KE 0 38|KG 41 75|KH 12 105|KI 1 173 3000|KM -12 44|KN 17 -63|KP 40 127|KR 36 128|KW 29 48|KY 19 -81|KZ 48 67 1500|LA 18 105|LB 34 36|LC 14 -61|LI 47 10|LK 7 81|LR 6 -9|LS -29 28|LT 55 24|LU 50 6|LV 57 25|LY 27 17 800|MA 32 -6 700|MC 44 7|MD 47 29|ME 43 19|MF 18 -63|MG -19 47 700|MH 8 169|MK 42 22|ML 17 -4 900|MM 21 96 900|MN 46 104 1100|MO 22 113|MP 15 146|MQ 15 -61|MR 20 -10 700|MS 17 -62|MT 36 14|MU -20 57|MV 3 73|MW -13 34|MX 23 -102 1700|MY 4 109 900|MZ -18 35 1000|NA -22 17 700|NC -21 165|NE 17 9 800|NF -29 168|NG 9 8 700|NI 13 -85|NL 52 5|NO 64 11 1000|NP 28 84|NR -1 167|NU -19 -170|NZ -41 174 900|OM 21 57 600|PA 9 -80|PE -10 -76 1000|PF -17 -149 1500|PG -6 147 800|PH 12 122 900|PK 30 70 900|PL 52 19|PM 47 -56|PR 18 -66|PS 32 35|PT 39 -8 1500|PW 7 134|PY -23 -58|QA 25 51|RE -21 55|RO 46 25|RS 44 21|RU 60 80 4500|RW -2 30|SA 24 45 1000|SB -9 160|SC -5 55|SD 15 30 900|SE 62 15 800|SG 1 104|SI 46 15|SJ 78 16|SK 49 20|SL 8 -12|SM 44 12|SN 14 -14|SO 5 46 800|SR 4 -56|SS 8 30|ST 1 7|SV 14 -89|SX 18 -63|SY 35 38|SZ -26 31|TC 22 -72|TD 15 19 800|TG 8 1|TH 15 101 800|TJ 39 71|TL -9 126|TM 39 60 600|TN 34 9|TO -20 -175|TR 39 35 800|TT 11 -61|TV -8 178|TW 24 121|TZ -6 35 700|UA 49 32 700|UG 1 32|US 40 -98 6500|UY -33 -56|UZ 41 64 700|VA 42 12|VC 13 -61|VE 7 -66 800|VG 18 -65|VI 18 -65|VN 16 107 900|VU -16 167|WF -13 -176|WS -14 -172|XK 43 21|YE 15 48 600|YT -13 45|ZA -29 25 900|ZM -14 28 700|ZW -19 30`;
const DEFAULT_REACH_KM = 400;
const AT = new Map(
  PLACES.split('|').map((x) => {
    const [c, lat, lon, reach] = x.split(' ');
    return [c!, { lat: Number(lat), lon: Number(lon), reach: Number(reach ?? DEFAULT_REACH_KM) }] as const;
  }),
);

/** At least this many km lie between a place in one country and a place in the other (0 for neighbours, or a country we don't know). */
export function kmBetween(a: string, b: string): number {
  const x = AT.get(a);
  const y = AT.get(b);
  if (!x || !y || a === b) return 0;
  const rad = (d: number) => (d * Math.PI) / 180;
  const h =
    Math.sin(rad(y.lat - x.lat) / 2) ** 2 +
    Math.cos(rad(x.lat)) * Math.cos(rad(y.lat)) * Math.sin(rad(y.lon - x.lon) / 2) ** 2;
  return Math.max(0, 2 * 6371 * Math.asin(Math.min(1, Math.sqrt(h))) - x.reach - y.reach);
}
