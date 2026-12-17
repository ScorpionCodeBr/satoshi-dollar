# Signet — Levantamento do Ambiente (SATD / SFD / Satoshi Mirror)

> **Update 2026-12-15 (American English; the survey below is the
> dated 2026-12-09/10 field log, kept as history):** the faucet
> blocker is resolved — 20,000 confirmed Signet sats per wallet
> (block 335210), WP1 test payment confirmed (block 335217), and
> the WP5 live leg completed at smaller notional (blocks
> 335229/335239/335245, both vaults SETTLED). Current record:
> `RUNBOOK.md` §5–§5.1, `WP1_ENVIRONMENT.md` update note, and
> `../PHASE1_PLAN.md` §8.

**Data:** 2026-12-09/10 (UTC-3, noite de 09/12 → madrugada de 10/12)
**Escopo:** WP1 do `PHASE1_PLAN.md` (SATD) — ambiente Signet compartilhado pelos
protótipos SATD, SFD e Satoshi Mirror. Trabalho só local. Nada foi subido ao
GitHub, nada em mainnet, nenhum dinheiro real, nenhum token criado.

## Resumo executivo

| Item | Estado |
|---|---|
| `python3` 3.12.3 | ✅ presente (já estava) |
| `bitcoind` / `bitcoin-cli` v32.1.0 | ✅ instalados e verificados (GPG + SHA256) |
| `cargo` / `rustc` 1.100.1 | ✅ instalados via rustup 1.29.3 |
| Check de ambiente (`scripts/check_signet_env.py`) | ✅ **VERDE** — os 4 tools presentes, inclusive com PATH limpo |
| Nó local `bitcoind` em modo Signet | ⚠️ rodando, mas **preso no bloco 0 — sem sincronizar** |
| Carteiras `satd-user` e `satd-hp` | ✅ criadas, endereços bech32 gerados |
| Faucet (test coins) | ❌ **BLOQUEADO** — exige navegador com captcha (Turnstile) |
| Transação de teste entre carteiras | ❌ não executada (sem coins, sem sync) |
| Aceitação WP1 | ❌ **não atendida** (falta: coins de faucet + tx confirmada) |

**Causa raiz do bloqueio:** a rede desta VM intercepta TCP direto para a
internet (um handshake P2P recebe um banner em texto `"muse: Other TCP
connecti..."` em vez de um peer Bitcoin) e o proxy de egresso HTTP aceita
`CONNECT` para a porta 38333 (responde `200 Connection Established`), mas
**nenhum byte P2P jamais atravessa o túnel** — testado com mensagem `version`
válida, 0 bytes de resposta em 25 s. O `bitcoind` tentou dezenas de seeds por
~30 min e manteve **0 peers, 0 blocos**. Detalhes e evidências em §5.

**Caminho viável que ficou de pé:** nó local (para chaves, endereços,
construção/assinatura de tx) + **API pública Signet da mempool.space via
HTTPS** (verificada: altura do tip e consulta de endereço funcionam) para
inspeção de cadeia e broadcast. O plano aceita endpoint RPC público como
alternativa ao nó local (`PHASE1_PLAN.md` §3).

---

## 1. O que foi instalado / configurado

### 1.1 Bitcoin Core 32.1.0

```bash
mkdir -p ~/workspace/tools/bitcoin-core-32.1 ~/.local/bin
cd ~/workspace/tools/bitcoin-core-32.1
curl -sSLO https://bitcoincore.org/bin/bitcoin-core-32.1/bitcoin-32.1-x86_64-linux-gnu.tar.gz
curl -sSLO https://bitcoincore.org/bin/bitcoin-core-32.1/SHA256SUMS
curl -sSLO https://bitcoincore.org/bin/bitcoin-core-32.1/SHA256SUMS.asc
```

Verificação (o primeiro download veio truncado; retomado com `curl -C -`):

- `sha256sum --ignore-missing --check SHA256SUMS` →
  `bitcoin-32.1-x86_64-linux-gnu.tar.gz: OK`
- GPG (`gpg --verify SHA256SUMS.asc SHA256SUMS`, chaves importadas de
  `raw.githubusercontent.com/bitcoin-core/guix.sigs/main/builder-keys/` —
  o keyserver `keyserver.ubuntu.com` falhou): **2 assinaturas boas** —
  `Good signature from "Michael Ford (bitcoin-otc)"`
  (fingerprint `E777 299F C265 DD04 7930 70EB 944D 35F9 AC3D B76A`) e
  `Good signature from "Ava Chow <me@achow101.com>"`
  (fingerprint `1528 1230 0785 C964 44D3 334D 1756 5732 E08E 5E41`).
  As demais assinaturas não puderam ser checadas (chaves públicas não
  importadas) — esperado sem importar todas as chaves.

Instalação (dentro de `$HOME`, para sobreviver a reinício da VM):

```bash
tar xzf bitcoin-32.1-x86_64-linux-gnu.tar.gz   # em ~/workspace/tools/bitcoin-core-32.1/
for b in bitcoind bitcoin-cli bitcoin-wallet bitcoin-tx; do
  ln -sf $PWD/bitcoin-32.1/bin/$b ~/.local/bin/$b
  ln -sf $PWD/bitcoin-32.1/bin/$b /usr/local/bin/$b   # conveniência; fora de $HOME (efêmero)
done
```

Versões:

```
$ bitcoind --version
Bitcoin Core daemon version v32.1.0 bitcoind
$ bitcoin-cli --version
Bitcoin Core RPC client version v32.1.0
```

### 1.2 Rust toolchain (rustup 1.29.3, stable 1.100.1)

```bash
curl -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal
```

**Incidente:** o serviço reiniciou no meio da instalação; o toolchain ficou
parcial (cargo funcionava, `rustc` quebrado: `error: missing manifest in
toolchain 'stable-x86_64-unknown-linux-gnu'`). Corrigido com:

```bash
rustup toolchain install stable --force
rustup default stable
```

Versões finais:

```
$ cargo --version
cargo 1.100.1 (3acc79c0c 2026-11-05)
$ rustc --version
rustc 1.100.1 (20ddd0171 2026-11-25)
```

PATH adicionado ao `~/.profile` (vale para shells de login futuros):

```bash
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
```

Symlinks de `cargo`/`rustc`/`rustup` também criados em `/usr/local/bin`, para
o check passar mesmo sem o `~/.profile` carregado.

### 1.3 Nó Signet local — `~/.bitcoin/bitcoin.conf`

```ini
# SATD Signet prototype node — local only, Signet ONLY, no mainnet.
signet=1
server=1
daemon=1
rpcuser=satd
rpcpassword=<32 caracteres aleatórios, gerados com /dev/urandom>
txindex=1
proxy=127.0.0.1:1080
[signet]
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
```

Detalhes:

- Arquivo com permissão `600`. A senha RPC **não** está neste documento nem
  no repo — só em `~/.bitcoin/bitcoin.conf`.
- `rpcbind` precisou ir para a seção `[signet]`: o Core 32 recusou o start
  com `Config setting for -rpcbind only applied on signet network when in
  [signet] section`.
- `proxy=127.0.0.1:1080` aponta para a bridge SOCKS5 (§1.4). Sem proxy o nó
  também não conecta (0 peers).
- Datadir: `~/.bitcoin/signet/` (padrão). Processo rodando: `bitcoind -daemon`.
- Start/stop:
  ```bash
  bitcoind -daemon            # inicia (lê ~/.bitcoin/bitcoin.conf)
  bitcoin-cli -signet stop    # para
  bitcoin-cli -signet getblockchaininfo
  ```

### 1.4 Bridge SOCKS5 → HTTP CONNECT — `prototype/tools/socks5_connect_bridge.py`

Motivo: o `bitcoind` só sabe usar proxy SOCKS5 (`-proxy`), mas a saída desta
VM é um proxy HTTP de egresso (`$HTTPS_PROXY`, `hatch-egress-proxy:3128`).
A bridge aceita SOCKS5 sem autenticação em `127.0.0.1:1080` e abre um túnel
`CONNECT host:38333` pelo proxy de egresso (credenciais lidas do ambiente,
como o curl faz). Só stdlib Python, sem dependências.

```bash
# iniciar (já está rodando; log em prototype/tools/logs/bridge.log)
nohup python3 ~/workspace/satoshi-dollar/prototype/tools/socks5_connect_bridge.py \
  > ~/workspace/satoshi-dollar/prototype/tools/logs/bridge.log 2>&1 &
# parar
pkill -f socks5_connect_bridge.py
```

**Resultado:** a bridge funciona para HTTPS (ex.: `curl --socks5-hostname
127.0.0.1:1080 https://mempool.space/signet/api/blocks/tip/height` retorna
a altura), mas os túneis para a porta P2P 38333 nunca entregam bytes (ver
§5). A bridge fica documentada aqui porque pode voltar a ser útil se a
política de egresso mudar — hoje ela **não** resolve o sync.

### 1.5 Carteiras (só endereços públicos; nenhuma chave privada registrada)

```bash
bitcoin-cli -signet createwallet "satd-user"
bitcoin-cli -signet createwallet "satd-hp"
bitcoin-cli -signet -rpcwallet=satd-user getnewaddress "" "bech32"
# tb1q67kkpw78au6636408pckl7zyw03326t4z9xyx7
bitcoin-cli -signet -rpcwallet=satd-hp getnewaddress "" "bech32"
# tb1qenu33gghr3pmh604kdmq9xgmqhczpvmal5d9jr
```

- Saldos: `0.00000000` nas duas (sem coins, nó sem sync).
- Carteiras descriptor padrão do Core 32.1, geradas localmente, nunca usadas
  em mainnet, sem valor real. Arquivos de carteira em
  `~/.bitcoin/signet/wallets/` — **nunca** copiar para o repo nem para o chat.

---

## 2. Como reproduzir o setup

Numa VM limpa (Ubuntu 24.04, Python 3.12, acesso ao proxy de egresso):

```bash
# 1. Bitcoin Core 32.1 (verificar SHA256 + GPG como em §1.1)
# 2. Rust
curl -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal
rustup default stable
# 3. PATH (ou use os symlinks em /usr/local/bin)
echo 'export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"' >> ~/.profile
# 4. Config do nó (gerar rpcpassword novo!) e start
#    — copiar a estrutura de ~/.bitcoin/bitcoin.conf (§1.3)
bitcoind -daemon
# 5. Check
python3 ~/workspace/satoshi-dollar/scripts/check_signet_env.py
# 6. Carteiras
bitcoin-cli -signet createwallet "satd-user"
bitcoin-cli -signet createwallet "satd-hp"
```

Tempo gasto: downloads ~1 min; o restante foi diagnóstico de rede (§5).

---

## 3. Resultado do check de ambiente

Saída real de `python3 scripts/check_signet_env.py` (2026-12-10 ~01:16 UTC),
repetida com PATH padrão limpo (`env -i ... PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`):

```
SATD Signet environment (PHASE1_PLAN.md WP1)
  python3: 3.12.3 (present)
  bitcoind: present
  bitcoin-cli: present
  cargo: present
  rustc: present
  All WP1 tools present.
```

Antes da instalação, o mesmo script reportava os 4 tools como
`MISSING — install before WP1` (estado registrado em
`prototype/WP1_ENVIRONMENT.md`).

**Atenção:** o check só verifica presença dos binários no PATH. Ele **não**
verifica sync do nó, saldo, nem acesso ao faucet — estar verde não significa
WP1 aceito (ver §4).

---

## 4. O que falta para o primeiro protótipo DLC rodar

Ordem de desbloqueio (WP1 → WP2):

1. **Faucet (bloqueador imediato, precisa de navegador).** Pedir test coins
   para os dois endereços do §1.5 em https://signetfaucet.com
   (1.000–10.000 sats por pedido, limite diário por IP/endereço; formulário
   web + captcha Turnstile — não há API utilizável por linha de comando).
   Alternativas: https://alt.signetfaucet.com,
   https://signetfaucet.bublina.eu.org, faucet de um provedor de testnet em chat
   (0,00102 sBTC/endereço). **Quantia de referência do plano:** o vault
   canônico precisa de 0,111111 BTC por lado (0,222222 BTC no total) —
   muito acima de um pedido de faucet; será preciso acumular vários pedidos
   (e dias) ou pedir valores maiores no faucet alternativo. Como subagente
   sem navegador, não foi possível executar este passo.
2. **Ver a chegada das coins.** Com o nó sem sync, usar a API pública:
   `curl https://mempool.space/signet/api/address/<endereço>` (verificada
   em §6) ou o explorer web. Só depois de ver saldo > 0 o passo 3 faz
   sentido.
3. **Transação de teste user → HP e confirmação.** Só é possível com o nó
   sincronizado (para construir/enviar via RPC local) **ou** com broadcast
   via API pública (`POST /signet/api/tx` na mempool.space) a partir de uma
   transação assinada localmente. Decidir o caminho quando houver coins.
4. **Sync do nó local (bloqueador estrutural).** Enquanto o egresso bloquear
   P2P, o nó local não sincroniza. Opções: (a) aceitar o modo "nó local
   offline + API pública" para o protótipo (o plano permite endpoint
   público); (b) pedir liberação de egresso para a porta 38333 / um relay
   SOCKS5 externo — decisão fora do alcance deste trabalho; (c) sincronizar
   via `submitheader`/`submitblock` alimentados pela API pública — gambiarra
   pesada (~334 mil headers), não recomendada.
5. **WP2 (fora deste levantamento):** avaliar `rust-dlc` contra os vetores
   do §8 do plano antes de construir o CLI — o plano já marca isso como o
   primeiro teste, porque se a lib não reproduzir os vetores dentro de
   1 satoshi, WP2 cresce.

---

## 5. Por que o nó não sincroniza — evidências

Ambiente de rede da VM: saída via proxy HTTP (`$HTTPS_PROXY`,
`hatch-egress-proxy:3128`, com autenticação). TCP direto é interceptado.

| Teste | Resultado |
|---|---|
| `bitcoind -signet` sem proxy, ~3 min | 0 peers, 0 blocos; DNS seed retornou só 2 endereços; 132 fixed seeds adicionadas, nenhuma conexão |
| TCP direto para `178.128.221.177:38333` + mensagem `version` | Resposta de **193 bytes em texto claro**: `"muse: Other TCP connecti..."` — interceptor, não um peer Bitcoin |
| TLS direto para `1.1.1.1:443` | `SSLError: WRONG_VERSION_NUMBER` — confirma interceptação de TCP direto |
| `curl` via proxy: `CONNECT 178.128.221.177:38333` | `HTTP/1.1 200 Connection Established` (2 vezes) — o proxy **aceita** CONNECT para 38333 |
| `curl telnet://178.128.221.177:38333` via proxy, com mensagem `version` de 110 bytes enviada | Túnel estabelecido, **0 bytes de resposta em 25 s**, timeout — nenhum byte P2P flui |
| CONNECT via Python (IPv4 e IPv6) para `178.128.221.177:38333` e `35.217.13.118:38333` | Sem resposta do proxy dentro de 10–15 s (timeout) |
| Bridge SOCKS5 (§1.4) + `bitcoind -proxy=127.0.0.1:1080`, ~30 min, dezenas de seeds | Log da bridge: todos os `CONNECT ...:38333 failed: timed out` (incl. DNS seeds `seed.signet.bitcoin.sprovoost.nl`, `seed.signet.achownodes.xyz` e endereços `.onion`); `getpeerinfo` = 0, `blocks` = 0, `headers` = 0 |
| Controle: HTTPS via proxy e via bridge | `mempool.space` responde em ~0,4 s — o egresso HTTP funciona; só o tráfego P2P/38333 é afetado |

Referência de altura na rede (para comparar com o nó local): tip Signet
**334.523** em 2026-12-10 ~01:55 UTC (via mempool.space).

Conclusão: **P2P Bitcoin (porta 38333) não funciona a partir desta VM.**
Não é problema de configuração do nó, de DNS, nem de peer específico — é
bloqueio/neutralização no egresso. O nó local fica útil como carteira +
construtor/assinador offline; a visão da cadeia vem da API pública (§6).

---

## 6. Endpoint público verificado (fallback do plano)

`https://mempool.space/signet/api/` — testado e funcionando via proxy HTTPS:

```bash
curl -sS https://mempool.space/signet/api/blocks/tip/height
# 334523
curl -sS https://mempool.space/signet/api/address/tb1q67kkpw78au6636408pckl7zyw03326t4z9xyx7
# {"address":"tb1q67kkpw78au6636408pckl7zyw03326t4z9xyx7","chain_stats":{"funded_txo_count":0,...,"tx_count":0},...}
```

Serve para: altura do tip, consulta de endereço/saldo, consulta de tx,
broadcast (`POST /signet/api/tx`). É um serviço de terceiro (não é o nosso
nó) — adequado ao protótipo, não à produção. Se ele cair, o protótipo perde
a visão da cadeia até o nó local sincronizar.

---

## 7. Riscos

- **Faucet (risco já previsto no plano §7):** disponibilidade fora do
  controle do projeto; valores por pedido (1–10k sats) são ordens de
  magnitude abaixo dos 0,22 BTC do vault canônico — o funding do vault
  exigirá muitos pedidos/dias ou o faucet alternativo. Sem coins, WP1 e
  WP5 não andam.
- **RPC/API pública:** dependência de terceiro (mempool.space) para visão
  da cadeia e broadcast enquanto o nó local não sincroniza; se o serviço
  ficar fora do ar ou rate-limitar, o protótipo trava.
- **Egresso da VM:** qualquer mudança na política do proxy pode quebrar
  até o acesso HTTPS; o sync P2P depende de liberação que não foi pedida
  nem concedida.
- **Bridge SOCKS5 local:** processo `nohup` sem supervisão — se morrer, o
  nó perde o proxy (e, hoje, isso não muda nada prático, pois o túnel não
  entrega bytes; mas se o egresso passar a permitir P2P, a bridge precisa
  estar no ar — verificar com `ps aux | grep socks5`).
- **Chaves de teste:** carteiras em `~/.bitcoin/signet/wallets/` contêm
  chaves privadas de testnet (sem valor, mas nunca reutilizar em mainnet
  nem copiar para repo/chat). Senha RPC só em `~/.bitcoin/bitcoin.conf`
  (0600).
- **Persistência:** symlinks em `/usr/local/bin` são conveniência e podem
  sumir se a VM for recriada; o durável é `~/workspace/tools/` +
  `~/.local/bin` + `~/.cargo` + `~/.profile` + `~/.bitcoin/`.
- **`rust-dlc` (risco do plano §7):** biblioteca pode estar desatualizada
  ou não reproduzir os vetores §8 — testar antes de WP2/WP4.

---

## 8. Estado final (para quem for continuar)

```bash
# Processos rodando
bitcoind -daemon                    # Signet, bloco 0, 0 peers (PID 4597 em 10/12 ~01:45 UTC)
python3 prototype/tools/socks5_connect_bridge.py   # 127.0.0.1:1080 (PID 2676)

# Verificações rápidas
python3 scripts/check_signet_env.py                    # deve estar VERDE
bitcoin-cli -signet getblockchaininfo                  # chain=signet, blocks=0 (não sincronizado)
bitcoin-cli -signet -rpcwallet=satd-user getbalance    # 0.0 — aguardando faucet
curl -sS https://mempool.space/signet/api/blocks/tip/height   # altura real da rede
```

**Não verificado neste trabalho:** recebimento de coins (faucet pendente),
transação de teste, sync do nó, `rust-dlc` (WP2), e qualquer passo que
exija navegador (faucet) ou liberação de rede. Nenhum desses itens foi
dado como feito — todos estão listados acima como pendentes/bloqueados.

*Documento gerado pelo levantamento de ambiente de 2026-12-09/10. Não
altera whitepapers nem planos de fase — apenas registra o estado do
ambiente e os próximos passos.*
