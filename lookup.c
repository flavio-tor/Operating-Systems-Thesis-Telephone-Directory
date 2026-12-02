#include <unistd.h> //libreria per le funzioni di I/O e gestione dei file
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "lookup.h" 
#define NOT_FOUND 2 //non trovato
#define FOUND 1 //trovato
#define RD 0 //read-only
#define WR 1 //write-only
#define RDWR 2 //read-write

//in questo file sono contenute tutte le funzioni relative alle interazioni con i seguenti file:
char *contacts_file = "contacts"; //file dei contatti e dei numeri di telefono (scrittura e lettura)
char *access_file = "passwd"; //file degli username, degli hash delle password e dei permessi (solo lettura)


char *searchname(FILE *f, char *name, char **lookup_tok){ 
/* 
 * funzione ausiliaria che cerca un nome all'inizio delle righe di un file CSV e restituisce la riga corrispondente già tokenizzata una volta.
 * f: puntatore al file aperto in lettura. name: stringa contenente il nome da cercare.
 * lookup_tok: puntatore di stato utilizzato da strtok_r per thread-safety.
 * valore di ritorno: puntatore al buffer allocato dinamicamente contenente la riga trovata, oppure NULL se il nome non è presente.
 * file interessati: 'contacts' e 'passwd'
*/

	int exit_cycle = 0; //variabile di controllo per il ciclo 
	char *buff = NULL, *curr; //buffer per la riga letta e puntatore al token corrente
	size_t l = 0; 
	int len; 

	do{
    	if ((len = getline(&buff, &l, f)) < 0){
        	if (feof(f) || ferror(f)) exit_cycle = NOT_FOUND; //se arrivo alla fine del file (oppure fallisce) senza trovare il nome, esco
        }
        else {
            curr = strtok_r(buff, ",", lookup_tok); //tokenizzo la riga letta. Il 1° token è il nome (nome del contatto (in contacts) o lo username (in passwd))
            if (curr != NULL && strcmp(curr, name) == 0) {
                exit_cycle = FOUND; //se il nome corrisponde a quello cercato, esco
            }
        }
    } while(!exit_cycle); 

    if (exit_cycle == NOT_FOUND) { 
        if (buff != NULL) free(buff); //se il nome non é nel file libero la memoria allocata da getline prima di ritornare NULL.
        return NULL;
    }
	
	return buff;
	
}

int lookup_access(char *uname, char *pass){ 
/* 
 * funzione che verifica le credenziali di accesso confrontando l'hash salvato nel file delle password con quello ricevuto dal client.
 * uname: stringa contenente lo username da autenticare. pass: stringa contenente l'hash esadecimale della password inviata dal client.
 * valore di ritorno: 0 se username e password corrispondono, != 0 (1 o -1) se le credenziali non corrispondono.
 * file interessati: 'passwd'
*/
	
	FILE *f = fopen(access_file, "r"); //apro il file in lettura
	if (f == NULL) return -1;

	char *lookup_tok;
	char *buff = searchname(f, uname, &lookup_tok); //uso searchname per cercare lo username e ottenere la riga corrispondente tokenizzata

	fclose(f);

	if (buff == NULL) return -1;

	//passando NULL, strtok_r continua a tokenizzare la stringa precedente (già tokenizzata da searchname):
	char *curr = strtok_r(NULL, ",", &lookup_tok); //Il secondo token è l'hash (in passwd)
	
	int ret;

	if (strcmp(curr, pass) == 0){
		ret = 0; //se l'hash corrisponde, ritorno 0 (accesso consentito)
	}
	else ret = 1; //se l'hash non corrisponde, ritorno 1 (accesso negato)

	free(buff); //libero la memoria allocata da searchname prima di ritornare il risultato

	return ret;

}

char *lookup_name(char *name){ 
/* 
 * funzione che cerca il numero di telefono di un contatto dal nome associato.
 * name: stringa contenente il nome del contatto da cercare.
 * valore di ritorno: puntatore a una nuova stringa contenente il numero di telefono, oppure NULL se il contatto non esiste.
 * file interessati: 'contacts'
*/

	if (name == NULL) return NULL;

	FILE *f = fopen(contacts_file, "r"); //apro il file in lettura
	if (f == NULL) return NULL;
	
	char *lookup_tok;
	char *buff = searchname(f, name, &lookup_tok); //Uso searchname per cercare il nome e ottenere la riga corrispondente tokenizzata

	fclose(f);

	if (buff == NULL) return NULL;

	char *curr = strtok_r(NULL, ",", &lookup_tok); //Il secondo token è il numero di telefono (in contacts)

#ifdef DEBUG
	printf("Number to dup: %s\n", curr);
#endif

	char *ret = strdup(curr); //duplico il numero di telefono in una nuova stringa, per poi liberare il buffer
	
	free(buff);

	return ret; //ritorno il numero di telefono re-allocato (oppure NULL se il contatto non esiste)
	
}

int get_permissions(char *name){ 
/* 
 * funzione che cerca un utente nel file delle password e ne recupera il livello di permessi.
 * name: stringa contenente lo username dell'utente.
 * valore di ritorno: intero rappresentante i permessi, oppure -1 se l'utente non viene trovato.
 * file interessati: 'passwd'
*/
	
	FILE *f = fopen(access_file, "r"); //apro il file in lettura

	if (f == NULL) return -1;

	char *lookup_tok;
	char *buff = searchname(f, name, &lookup_tok); //Uso searchname per ottenere la riga corrispondente all'username tokenizzata

	fclose(f);

	if (buff == NULL) return -1;

	strtok_r(NULL, ",", &lookup_tok); //il secondo token è l'hash -> lo salto perché non mi serve
	
	char *curr = strtok_r(NULL, ",", &lookup_tok); //il terzo token è il numero di permessi 
	
	int ret = atoi(curr); //converto la stringa in intero

	free(buff);

	return ret;
}

int add_contact(char *name, char *number){ 
/* 
 * funzione che aggiunge un nuovo contatto in coda al file dei contatti nel formato CSV "nome,numero,\n".
 * name: stringa contenente il nome del contatto da salvare.
 * number: stringa contenente il numero di telefono da salvare.
 * valore di ritorno: 0 se l'operazione è andata a buon fine, -1 in caso di errore.
 * file interessati: 'contacts'
*/

	FILE *f = fopen(contacts_file, "a"); //apro il file in scrittura in modalità append (aggiunta in coda)
	if (f == NULL) return -1;

	fprintf(f, "%s,%s,\n", name, number); //aggiungo il contatto al file dei contatti con il formato "nome,numero,\n" (stile CSV)
	fflush(f); //svuoto il buffer per forzare scrittura su disco
	fclose(f);

	return 0;

}