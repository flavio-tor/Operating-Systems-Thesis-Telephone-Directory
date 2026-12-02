#include "net_utils.h"
#include <errno.h> //libreria standard: errno, strerror
#include <netinet/in.h> //libreria di rete POSIX: struct sockaddr_in
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/socket.h> //libreria di rete POSIX: socket, connect, send, recv
#include <openssl/sha.h>
#include "shahash.h" 
#define MAX_RESPONSE_LENGTH 20 //lunghezza massima della risposta del server
#define MAX_NAME 128 //numero massimo di caratteri per il nome del contatto
#define MAX_UNAME 128 //numero massimo di caratteri per lo username
#define PASS_LEN SHA512_DIGEST_LENGTH*2 // 128 = lunghezza in caratteri dell'hash esadecimale.
#define MAX_NUM 20 //numero massimo di caratteri per il numero del contatto
#define USER_ERROR 30 //codice di errore per errori dell'utente 
#define flushstream(stdin) while(getchar() != '\n') //flush dello stdin


void err_man(char *s){
    /*
	 * funzione di gestione degli errori: stampa un messaggio di errore e termina il programma.
	 * s: stringa descrittiva dell'operazione che ha generato l'errore. valore di ritorno: none
    */
    fprintf(stderr, "%s error; errno is %s. Exiting\n", s, strerror(errno));
    exit(EXIT_FAILURE);
}

void login_process(int sockfd){
	/*
	 * funzione che gestisce il processo di login: chiede username e password, calcola l'hash SHA-512,
	 * li invia al server e attende l'esito. Se le credenziali non sono valide, ripete la procedura.
	 * sockfd: file descriptor del socket TCP connesso al server. valore di ritorno: none
    */
   
	char *temp_name; //puntatore alla stringa grezza (oltre ad essere invalida potrebbe essere troppo lunga) dello username letta da stdin
	char *uname; //puntatore allo username definitivo (da validare e inviare al server)
	char *pass; //puntatore alla password in chiaro digitata dall'utente -> privacy: rimane solo in memoria locale e non viene inviata in rete.
	char result[MAX_RESPONSE_LENGTH + 1]; //buffer usato per ricevere dal server la stringa di esito dell'autenticazione: "ACCESS_GRANTED" oppure "INVALID_ACCESS".
	char *encrypted; //puntatore al digest SHA-512 della password (formattato e inviato al server).

	login:

    printf("Insert username (max %d chars): ", MAX_UNAME);
	fflush(stdout); 
	scanf("%ms", &temp_name); //lettura username

	uname = strndup(temp_name, MAX_UNAME); //copio al massimo MAX_UNAME caratteri, evitando buffer overflow 
	if (uname == NULL) err_man("strndup()");

#ifdef DEBUG
	printf("got: %s, %s\n", temp_name, uname);
#endif

	free(temp_name);

	if (strchr(uname, ':') != NULL || strchr(uname, ',') != NULL){ //vieto l'utilizzo dei caratteri ':' e ',' negli username (strchr ritorna NULL se non trova i caratteri)
		printf("Cannot use ':' or ',' as part of the username; try again\n");
		free(uname);
		goto login; //se l'username non è valido, libero la memoria e ripeto il processo di login
	}

    printf("Insert password: ");
    fflush(stdout); 
	scanf("%ms", &pass);

	encrypted = sha512_hash(pass); //calcolo l'hash SHA-512 della password

#ifdef DEBUG
	printf("sending:\n%s\n%s\n", uname, encrypted);
#endif

	char send_buff[MAX_UNAME + PASS_LEN + 2]; //preparo il buffer da inviare al server, che conterrà username e hash della password, formattato con i due punti (+2)

	memset(send_buff, 0, sizeof(send_buff)); //svuoto il buffer prima di riempirlo
	sprintf(send_buff, "%s:%s:", uname, encrypted); //formatto il buffer come: "username:password_criptata:"

	//Invio al server:
	if(send(sockfd, send_buff, MAX_UNAME + PASS_LEN + 2, 0) < 0) err_man("send()"); //invio username e hash al server

	//Ricezione della risposta dal server:
	if(recv(sockfd, result, MAX_RESPONSE_LENGTH, 0) <= 0) err_man("recv()"); //ricevo la risposta del server: "ACCESS_GRANTED" oppure "INVALID_ACCESS"

	if (strcmp("ACCESS_GRANTED", result) != 0){ //se la risposta non è ACCESS_GRANTED, l'accesso è negato, libero quindi la memoria e ripeto il processo di login
		printf("Invalid access credentials; try again\n");
		free(pass);
		free(encrypted);
		free(uname);

		goto login; //accesso negato, ripeto il processo di login
	}

	printf("Access granted; welcome %s\n", uname); //accesso consentito, stampo un messaggio di benvenuto

	free(encrypted);
	free(pass);
	free(uname);

	return;

}

int main(int argc, char **argv){
	/*
	 * funzione principale del client: inizializza il socket TCP, si connette al server, avvia il login
	 * e gestisce il ciclo delle operazioni (ricerca, inserimento, uscita).
	*/

    if (argc < 3){
        fprintf(stderr, "usage: program_name server_address server_port\n");
        exit(USER_ERROR);
    }

   //setup del socket
    int sockfd = socket(AF_INET, SOCK_STREAM, 0); //creazione del socket usando IPv4 (AF_INET) e protocollo TCP (SOCK_STREAM)
    if (sockfd < 0) err_man("(main) socket()");

#ifdef DEBUG
    printf("socket created\n");
#endif

    struct sockaddr_in server_addr; 

    memset(&server_addr, 0, sizeof(server_addr)); //azzero la struttura server_addr per sicurezza

#ifdef DEBUG
    printf("memory set to 0\n");
#endif

//riempio la struttura server_addr (endpoint di rete IPv4) impostando la famiglia IPv4 e convertendo porta e IP usando strtoport e strtoaddr:
    server_addr.sin_family = AF_INET; //imposto la famiglia del protocollo IPv4 
    server_addr.sin_port = strtoport(argv[2]); //converto la porta usando strtoport
    server_addr.sin_addr.s_addr = strtoaddr(argv[1]); //converto l'indirizzo IP usando strtoaddr 
    if (server_addr.sin_port == -1 || server_addr.sin_addr.s_addr == -1){
        fprintf(stderr, "invalid server address or port; the syntax should be XXX.XXX.XXX.XXX ABCDE\n");
        exit(USER_ERROR);
    }

//mi connetto al SERVER usando la funzione connect():
    printf("connecting to %s:%s\n", argv[1], argv[2]);
    if(connect(sockfd, (struct sockaddr *) &server_addr, sizeof(server_addr)) < 0) err_man("(main) connect()"); //avvio three-way-handshake con il server

#ifdef DEBUG
    printf("connection successful\n");
#endif

	//login dell'utente:
    login_process(sockfd); 

	//così facendo calcolo l'hash della password PRIMA di inviarlo al server, senza mai memorizzare la password in chiaro in memoria per privacy

	char op; //carattere per comunicare operazione scelta dall'utente 
	char response[MAX_RESPONSE_LENGTH + 1]; //Buffer per ricevere i messaggi di controllo dal server durante le operazioni: "OP_GRANT", "OP_NO_GRANT", "DONE", "C_EXISTS"
	char name[MAX_NAME + 1]; //Buffer in cui viene letto da tastiera il nome del contatto da cercare (case 1) o da inserire (case 2)
	char number[MAX_NUM + 1]; //Buffer usato in 2 modi: in case 1 riceve dal server il numero di telefono trovato; 
							  //in case 2 memorizza il numero di telefono digitato dall'utente prima dell'invio.
	int int_op; //intero letto da tastiera rappresentante l'operazione scelta dall'utente (1 = ricerca, 2 = inserimento, 3 = uscita)
	int name_len; //lunghezza nome inserito dall'utente
	int num_len; //lunghezza per numero da server (case 1) o numero da tastiera (case 2)
	char send_buffer[MAX_NAME + MAX_NUM + 2]; //Buffer di invio di dimensione fissa (150 byte: 128 nome + 20 numero + 2 separatori :);
											  //per formattare i dati nel formato nome:numero: e spedirli in un'unica send() al server.

	//le informazioni saranno inviate nel formato: nome:numero, ma solamente nel caso in cui si abbia bisogno di inviare più di una stringa alla volta

    while(1){
        //loop principale del client: chiede all'utente quale operazione vuole eseguire, la invia al server e riceve la risposta. 
		//Se l'operazione è permessa, procede con la richiesta.

		oploop:

		printf("----\nChoose the operation you want to perform:\n1) Find contact\n2) Create contact\n3) Quit\nInsert operation: ");
		fflush(stdout);
		if(scanf("%d", &int_op) != 1){
			printf("Invalid format: operation must be an integer; try again\n");
			flushstream(stdin);
			goto oploop;
		}

		if (int_op < 1 || int_op > 3){
			printf("Invalid operation; try again\n");
			goto oploop;
		}

		flushstream(stdin); //subito dopo la validazione rimuovo '\n' rimasto in stdin.
		op = int_op + '0'; //converto il numero intero in carattere (ASCII) ('1', '2', '3') per inviarlo al server

#ifdef DEBUG
		printf("operation: %c\n", op);
#endif
		
		if (send(sockfd, &op, 1, 0) < 0) err_man("send()"); //invio il byte rappresentante l'operazione scelta al server

		if (recv(sockfd, response, MAX_RESPONSE_LENGTH, 0) <= 0) err_man("recv()"); //ricevo la risposta del server: "OP_GRANT" oppure "OP_NO_GRANT"

		if (strcmp(response, "OP_GRANT") != 0){
			printf("Operation not permitted; user doesn't have the permissions to perform %s\n", (int_op == 1 ? "read" : "write"));
			goto oploop; //se l'operazione non è permessa, stampo un messaggio e ripeto il loop
		}

		printf("Operation permitted\n----\n");

		switch(int_op){ //se l'operazione è permessa, eseguo il case corrispondente: 1 = ricerca contatto, 2 = inserimento contatto, 3 = uscita
			
			case 1: //ricerca di un contatto: chiede il nome del contatto, lo invia al server e riceve il numero associato
				printf("Insert the name of the contact (max 128 characters): "); 
				fflush(stdout);

				name_len = read(0, name, MAX_NAME);

				if (name_len <= 0) err_man("read()");
				name[name_len - 1] = '\0';

				while(strchr(name, ':') != NULL || strchr(name, ',') != NULL){
					printf("Can't have ':' or ',' in contact names; try again\n");
					name_len = read(0, name, MAX_NAME);
					if (name_len <= 0) err_man("read()"); name[name_len - 1] = '\0';
				}

				if (send(sockfd, name, name_len, 0) < 0) err_man("send()"); //invio il nome del contatto al server

				num_len = recv(sockfd, number, MAX_NUM, 0); //ricevo il numero del contatto dal server (o la stringa "NOT_FOUND" se il contatto non esiste)

				if (num_len <= 0) err_man("recv()");

				if (strcmp(number, "NOT_FOUND") == 0){
					printf("Contact was not found\n"); //se il contatto non esiste, stampa un messaggio di errore
				}
				else{
					printf("-----\nName: %s\nNumber: %s\n-----\n", name, number); //se il contatto esiste, stampa il nome e il numero del contatto
				}

				break;

			case 2: //inserimento di un contatto: chiede il nome e il numero del contatto, li invia al server e riceve una risposta 

                printf("Insert the name of the contact (max 128 characters): ");
                fflush(stdout);

                name_len = read(0, name, MAX_NAME); //leggo il nome del contatto da stdin
                if (name_len <= 0) err_man("read()");
                name[name_len - 1] = '\0';
                
                while(strchr(name, ':') != NULL || strchr(name, ',') != NULL){ //verifico la validità del nome del contatto
                    printf("Can't have ':' or ',' in contact names; try again\n");
                    name_len = read(0, name, MAX_NAME);
                    if (name_len <= 0) err_man("read()");
                    name[name_len - 1] = '\0';
                }

                printf("Insert contact number (max 20 characters): ");
                fflush(stdout);

                num_len = read(0, number, MAX_NUM); //leggo il numero del contatto da stdin
                if (num_len <= 0) err_man("read()");
                number[num_len - 1] = '\0';
                                
                while(strchr(number, ':') != NULL || strchr(number, ',') != NULL){ //verifico la validità del numero del contatto
                    printf("Can't have ':' or ',' in contact numbers; try again\n");
                    num_len = read(0, number, MAX_NUM);
                    if (num_len <= 0) err_man("read()");
                    number[num_len - 1] = '\0';
                }

                memset(send_buffer, 0, sizeof(send_buffer)); //azzero il buffer di invio prima di riempirlo
                sprintf(send_buffer, "%s:%s:", name, number); //formatto il buffer di invio come: "nome:numero:"

                if (send(sockfd, send_buffer, MAX_NAME + MAX_NUM + 2, 0) < 0) err_man("send()"); //invio il buffer al server

                printf("Contact sent\n");
                
                if (recv(sockfd, response, MAX_RESPONSE_LENGTH, 0) <= 0) err_man("recv()"); //ricevo la risposta del server: "DONE" se contatto aggiunto, "C_EXISTS" se il contatto esiste già
                
                if (strcmp(response, "DONE") == 0){
                    printf("Contact was added succesfully\n");
                }
                else{ 
                    printf("Contact already exists and was not added\n");
                }

                break;

			case 3: //uscita

				printf("Exiting; goodbye\n");
				close(sockfd); //chiudo il socket prima di uscire
				exit(0);
				break;

			default:

				printf("Invalid operation and undefined behaviour\n");
				err_man("undefined behaviour");
				break;
		}


    }

}
