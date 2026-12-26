// eval(message.content) in a comment; placeholders; constants. None should flag.
const token = "your-token-here";
const apiKey = process.env.API_KEY;
const s = "exec(rm -rf) in a string";
const two = eval("1+1");
void token; void apiKey; void s; void two;
