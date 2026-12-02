# Elenco Telefonico Concorrente (Client-Server TCP/IP in C)

Progetto sviluppato per il corso di **Sistemi Operativi** (A.A. 2025/2026) — Ingegneria Informatica, Università degli Studi di Roma "Tor Vergata".
Il sistema implementa una rubrica telefonica remota su socket POSIX (`AF_INET`, `SOCK_STREAM`) con gestione concorrente dei client tramite thread POSIX (`pthread`),
controllo degli accessi per profilo utente, hashing crittografico SHA-512 lato client (OpenSSL) e sincronizzazione delle scritture su file mediante semaforo POSIX (`sem_t`).

---

## Ordine consigliato per la lettura dei sorgenti

Per comprendere l'architettura dai moduli di base fino all'applicazione concorrente, si consiglia di consultare i file nel seguente ordine:

1. **Header (`net_utils.h`, `shahash.h`, `lookup.h`)**: definiscono le firme delle funzioni.
2. **Moduli di utilità di basso livello (`net_utils.c`, `shahash.c`)**: gestiscono rispettivamente la conversione di indirizzi IPv4 e porte in Network Byte Order e il calcolo del digest SHA-512 tramite OpenSSL.
3. **Livello di persistenza e accesso ai dati (`lookup.c`)**: implementa la ricerca e il salvataggio sui file `passwd` e `contacts` tramite `getline()` e tokenizzazione thread-safe (`strtok_r()`).
4. **Utility amministrativa offline (`add_user.c`)**: eseguibile stand-alone per registrare nuovi utenti nel file `passwd` con password già convertita in SHA-512 e relativo livello di permessi (`0`: lettura, `1`: scrittura, `2`: lettura/scrittura).
5. **Client interattivo (`client.c`)**: gestisce la connessione TCP, l'autenticazione con hashing locale della password e il protocollo applicativo verso il server.
6. **Server concorrente (`server.c`)**: inizializza il socket in ascolto, gestisce ciascun client su un thread detached dedicato, applica timeout e gestione segnali (`SIGPIPE`) e sincronizza gli accessi in scrittura tramite semaforo POSIX.
7. **Automazione della compilazione (`Makefile`)**: definisce i target di build standard (`make`) e diagnostica (`make debug`).

