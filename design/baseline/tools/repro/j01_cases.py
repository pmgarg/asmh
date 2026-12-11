# J01 cases from the final audit (old, new, direction) -> all must NOT be COMPATIBLE
CASES = [
 ("J01-a add optional typed input property", {"type": "object"}, {"type": "object", "properties": {"x": {"type": "string"}}}, "INPUT"),
 ("J01-b constrain unrestricted input array to integer items", {"type": "array"}, {"type": "array", "items": {"type": "integer"}}, "INPUT"),
 ("J01-c remove integer restriction from output array", {"type": "array", "items": {"type": "integer"}}, {"type": "array"}, "OUTPUT"),
 ("J01-d restrict additional input properties from number to integer", {"type": "object", "additionalProperties": {"type": "number"}}, {"type": "object", "additionalProperties": {"type": "integer"}}, "INPUT"),
 ("J01-e remove named property under additional-property restriction", {"type": "object", "properties": {"x": {"type": "string"}}, "additionalProperties": {"type": "integer"}}, {"type": "object", "additionalProperties": {"type": "integer"}}, "INPUT"),
]
