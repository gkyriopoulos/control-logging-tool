#include <stdio.h>
#include <unistd.h>
#include "rsa_assign_1_funcs.h"

#define PUBLIC_KEY_FILE "public.key"
#define PRIVATE_KEY_FILE "private.key"

int main(int argc, char **argv) {

	int opt;
	char* inputPath;
	char* outputPath;
	char* keyPath;

	int inputFlag = 0;
	int outputFlag = 0;
	int keyFlag = 0;
	int genFlag = 0;
	int deFlag = 0;
	int enFlag = 0;
	int req1 = 0;
	int req2 = 0;
	int req3 = 0;
	int req4 = 0;
	int genOK = 0;
	int deOK = 0;
	int enOK = 0;
	int genDONE = 0;
	int enDONE = 0;
	int deDONE = 0;

	while( (opt = getopt(argc, argv, "i:o:k:gdeh")) != -1 ){
   		switch(opt){
   			case 'i':
   				inputPath = optarg;
   				inputFlag = 1;
   				break;
   			case 'o':
   				outputPath = optarg;
   				outputFlag =1;
   				break;
   			case 'k':
   				keyPath = optarg;
   				keyFlag = 1;
   				break;
   			case 'g':
   				genFlag = 1;
   				break;
   			case 'd':
   				deFlag = 1;
   				break;
   			case 'e':
   				enFlag = 1;
   				break;
   			case 'h':
   				printf("Options:\n");
   				printf("-i	path	Path to the input file\n");
   				printf("-o	path	Path to the output file\n");
   				printf("-k	path	Path to the key file\n");
   				printf("-g		Perform RSA key-pair generation\n");
   				printf("-d		Decrypt input and store results to output\n");
   				printf("-e		Encrypt input and store results to output\n");
   				printf("-h	help	This help message\n");
   				return 0;
   			case '?':
   				fprintf(stderr, "Unknown option use -h for help.\n");
   				return -1;
		}	
	}
	
	/*Flag requirements for each function*/
	if(!genFlag && !deFlag && !enFlag){
		fprintf(stderr, "One of the arguements -g, -d, -e must be used.\n");
		return -1;
	}else{
		req1 = 1;
	}
	
	if(genFlag && (outputFlag || inputFlag || keyFlag || deFlag || enFlag)){
		fprintf(stderr, "The arguements -o, -i, -k, -e, -d cant be used with -g.\n");
		return -1;
	}else{
		req2= 1;
	}

	if( (deFlag || enFlag) && !(outputFlag && inputFlag && keyFlag) ){
		fprintf(stderr, "The arguements -i,-o and -k are always required when using -e/-d.\n");
		return -1;
	}else{
		req3 = 1;
	}

	if( deFlag && enFlag ){
		fprintf(stderr, "You can't encrypt and decrypt at the same time.\n");
		return -1;
	}else{
		req4 = 1;
	}

	/*Checking that the requirements are ok for each function.*/
	if( req1 && req2 && genFlag ){
		genOK = 1;
	}else if( req1 && req3 & req4 & deFlag ){
		deOK = 1;
	}else if ( req1 && req3 & req4 & enFlag ){
		enOK = 1;
	}else{
		fprintf(stderr, "Incorrect argument formatting use -h for help.\n");
		return -1;
	}

	/*If all the generation arguements are ok execute.*/
	if(genOK){
		genDONE = key_generation(PUBLIC_KEY_FILE, PRIVATE_KEY_FILE);
		printf("Key generation done!\n");
		if( genDONE != 1 ){
			fprintf(stderr, "Error in the key generation process.\n");
			return -1;
		}
	}

	/*If all the encryption arguements are ok execute.*/
	if(enOK){
		enDONE = encrypt(keyPath, inputPath, outputPath);
		printf("Encryption done!\n");
		if( enDONE != 1 ){
			fprintf(stderr, "Error in the encryption proccess.\n");
			return -1;
		}
	}

	/*If all the decryption arguements are ok execute.*/
	if(deOK){
		deDONE = decrypt(keyPath, inputPath, outputPath);
		printf("Decryption done!\n");
		if( deDONE != 1 ){
			fprintf(stderr, "Error in the decryption process.\n");
			return -1;
		}
	}

	return 0;
}

