/**
 * Origine de l'API quand elle est servie par un autre hôte que la PWA (scripts du cours : hôte par défaut = React,
 * hôte `api.*` = WAR). Vide = même origine (chemins relatifs). Ex. : https://api.dev.tuple-trace.me:8443
 * Lue au build (VITE_API_BASE) : aucune valeur secrète. Un build de production exige https.
 */
const raw = (import.meta.env.VITE_API_BASE ?? '').trim().replace(/\/+$/, '');
export const API_BASE: string = /^https:\/\/[^/\s]+$/.test(raw) ? raw : '';
