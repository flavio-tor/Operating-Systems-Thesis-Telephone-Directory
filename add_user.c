#include "shahash.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define flush(stdin) while(getchar() != '\n') //scarto input invalido (es. stringa invece di numero) rimasto nel buffer dello stdin

//programma amministrativo stand-alone che permette di registrare un nuovo utente nel file "passwd",
//salvando lo username, l'hash SHA-512 della password e il livello di permessi.


int user_exists(const char *username) {
	/*
	 * Funzione che verifica se uno username esiste già in passwd
	 * valore di ritorno: 1 se lo username esiste già in passwd, 0 altrimenti
	 * file interessati: 'passwd'
	*/

    FILE *fp = fopen("passwd", "r"); //apro il file passwd in lettura
    if (fp == NULL) {
        return 0; 
    }

    char *buff = NULL; 
    size_t l = 0;
    ssize_t read;
    int found = 0;

    while ((read = getline(&buff, &l, fp)) != -1) {

        char *user_tok = NULL; 
        char *token = strtok_r(buff, ",", &user_tok); //estrae il primo token prima della virgola (username)

        if (token != NULL && strcmp(token, username) == 0) {
            found = 1;
            break; //se lo trovo esco dal ciclo
        }
    }

    free(buff);
    fclose(fp);
    return found; //ritorna l'esito della ricerca
}


int main(){
	
	char *name, *pass; //nome utente, password in chiaro
	int perms; //permessi dell'utente 

	printf("name: ");
	fflush(stdout);
	scanf("%ms", &name);

	if (user_exists(name)) {
		printf("Error: user '%s' already exists.\n", name);
		free(name);
		return 1;
	}

	printf("password: ");
	fflush(stdout);
	scanf("%ms", &pass);

perms:

	printf("perms (0 rd, 1 wr, 2 rdwr): ");
	
	if(scanf("%d", &perms) != 1){ //verifico che l'input sia un intero
		flush(stdin); //scarto input invalido (es. stringa invece di numero) rimasto nel buffer dello stdin
		printf("invalid value; try again\n");
		goto perms;
	}

	if (perms < 0 || perms > 2){ //verifico validità dei permessi
		printf("not a valid permission; try again\n");
		goto perms;
	}

	char *cr = sha512_hash(pass); //calcolo l'hash della password (crittografia della password)

	FILE *f = fopen("passwd", "a"); //apro il file passwd in scrittura in modalità append 

	fprintf(f, "%s,%s,%d,\n", name, cr, perms); //formatto la riga come: nome,hash,permessi,
	fclose(f); 

	return 0;
}

