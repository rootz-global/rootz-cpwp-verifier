// The CPWP implementation the tests sign and check with: Rootz's stand-in (see cpwp-standin.js). Real use plugs in the
// CPWP publisher's own SDK with setCpwpVerifier().
import { verifyManifest } from './cpwp-standin.js';
import { setCpwpVerifier } from '../rootz/rootz-cpwp.js';
export { generateSigningKey, partyId, buildManifest, signManifest, verifyManifest, manifestHash } from './cpwp-standin.js';
setCpwpVerifier({ verifyManifest });
