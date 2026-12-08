# Contributing to STARS

Small contributions welcome. Your first edit doesn't need to be big — a
typo fix, a new ship name in the generator, a clearer label, a better
default config value. That is the whole point: nobody carries it alone.

## How

1. Fork the repo and create a branch for your change.
2. Make the change. Keep it small and focused.
3. Test it: start the server (`npm start`), open http://localhost:3000,
   and check the screen you touched. Run `node --check server.js` if you
   changed server code.
4. Open a pull request describing what changed and why.

## Notes

- Station data lives in `config/` — don't put real people's names or
  private details in the default config or the code.
- The default config (`config/default.json`) is the template every new
  user starts from. Keep it generic.
- If you change the config schema, update `config/README.md` too.
