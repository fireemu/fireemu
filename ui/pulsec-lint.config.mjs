import {
  awaitThenable,
  noMisusedPromises,
  recommended,
  switchExhaustivenessCheck,
} from "@pulsec/lint";

export default {
  rules: [...recommended, awaitThenable, noMisusedPromises, switchExhaustivenessCheck],
};
