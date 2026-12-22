// Typed access to the session's fault plan. The daemon validates the rules.
const PLAN='/v1/sessions/default/faultPlan';

export function createFaults(control){
  return Object.freeze({
    set:async rules=>{
      if(!Array.isArray(rules))throw TypeError('faults.set takes an array of { match, action } rules');
      return control('PUT',PLAN,{rules});
    },
    get:()=>control('GET',PLAN),
    clear:async()=>{await control('DELETE',PLAN);},
  });
}
