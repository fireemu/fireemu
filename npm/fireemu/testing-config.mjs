// Tells an inline `config` object written for fireemu from one that holds firebase.json content.

// Keys only a fireemu configuration has. The lists follow spec/config/fireemu.schema.json, and a
// test compares them with it.
const FIREEMU_SECTIONS=new Set(['firebaseJson','profile','productionExact','bind','network','projects','limits','rules','appCheck','events','pubsub','eventarc','scheduler','remoteConfig','trace','daemon']);
const FIREBASE_SECTIONS=new Set(['emulators','extensions','dataconnect','apphosting','remoteconfig']);
// Sections both files have. `fireemu` keys exist only in a fireemu configuration. `either` keys exist in
// both files and decide nothing. `likely` keys exist in both too, but the daemon reads them only from a
// fireemu configuration, so they decide when no firebase.json key does. Any other key is firebase.json's.
const SHARED_SECTIONS={
  // `firestore.rules` is a deprecated fireemu key that the daemon never reads, so an object with it means
  // the firebase.json key.
  firestore:{fireemu:['apiMode','assertionPort','databaseCreateTime','deletedDatabaseIdCooldownSeconds','enforceLimits','explain','history','indexFile','listenStreamLifetime','missingIndexes','pipeline','textIndexDefinitionFile','textSearch','ttlSweepIntervalSeconds'],likely:['edition','location']},
  auth:{fireemu:['allowCrossProjectIdTokens','allowUnsignedCustomTokens','allowUnsignedIdTokens','apiKeys','authorizedDomains','blockingFunctions','client','configOverrides','customTokenSigners','enabled','forwardInboundCredentials','idTokenSigning','idpAssertions','idpSigners','improvedEmailPrivacy','logActionCodes','mfa','multiTenant','passwordPolicy','passwordPolicyOverrides','projectIssuer','quota','quotaSimulation','requireClientApiKey','secretMaterialization','signIn','tenantIdFormat','tenants','totp'],either:['providers']},
  storage:{fireemu:['buckets','bufferedBodyBudgetBytes','cors','defaultBucket','maxObjectBytes','maxStoredBytes','mode','objectNameNormalization','persistence','publicBuckets','signedUrlKeys','spillObjectBytes','undeclaredBuckets'],either:['rules']},
  database:{fireemu:['defaultAccess']},
  hosting:{fireemu:['cacheControl','clientCountry']},
  functions:{fireemu:['allowLocalhostOrigins','authBlockingToken','clock','eventConcurrency','isolation','manifest','maxGlobalConcurrency','maxOutboxRecords','passthroughEnv','runner','taskDispatchDeadlineSeconds','taskNameReuse','taskRetryBackoff','taskRetryDefaults','unservedTriggers'],either:['source']},
};
// Internal: read by the schema test.
export const configKeys={fireemuSections:[...FIREEMU_SECTIONS],sharedSections:SHARED_SECTIONS};

const isObject=value=>value!==null&&typeof value==='object';

/** The first key of each kind in `input`, as a dotted path. */
function classifyKeys(input){
  const found={};
  for(const [name,value] of Object.entries(input)){
    if(FIREEMU_SECTIONS.has(name))found.fireemu??=name;
    else if(FIREBASE_SECTIONS.has(name))found.firebase??=name;
    if(!Object.hasOwn(SHARED_SECTIONS,name))continue;
    // Only firebase.json lists several databases, sites, buckets or codebases.
    if(Array.isArray(value))found.firebase??=name;
    if(!isObject(value))continue;
    const section=SHARED_SECTIONS[name];
    for(const key of Object.keys(value)){
      const kind=['fireemu','likely','either'].find(name=>section[name]?.includes(key))??'firebase';
      found[kind]??=`${name}.${key}`;
    }
  }
  return found;
}

/**
 * Returns an inline `config` object with `schemaVersion: 1` when it is a fireemu configuration that omits
 * the version, and returns firebase.json content unchanged. The caller's object is never modified.
 */
export function normalizeInlineConfig(input){
  if(!isObject(input)||input.schemaVersion!==undefined)return input;
  const {fireemu,likely,firebase}=classifyKeys(input);
  if(fireemu&&firebase){
    throw TypeError(`config mixes a fireemu setting (${fireemu}) with a firebase.json key (${firebase}): pass the fireemu settings as config, and name the Firebase file with the firebaseJson option`);
  }
  if(fireemu||(likely&&!firebase))return {...input,schemaVersion:1};
  return input;
}
