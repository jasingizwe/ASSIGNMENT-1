#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>

// ---------------- SHA-256 Implementation ----------------
#define ROTRIGHT(a,b) (((a) >> (b)) | ((a) << (32-(b))))
#define CH(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTRIGHT(x,2) ^ ROTRIGHT(x,13) ^ ROTRIGHT(x,22))
#define EP1(x) (ROTRIGHT(x,6) ^ ROTRIGHT(x,11) ^ ROTRIGHT(x,25))
#define SIG0(x) (ROTRIGHT(x,7) ^ ROTRIGHT(x,18) ^ ((x) >> 3))
#define SIG1(x) (ROTRIGHT(x,17) ^ ROTRIGHT(x,19) ^ ((x) >> 10))

typedef struct {
    uint8_t data[64];
    uint32_t datalen;
    uint64_t bitlen;
    uint32_t state[8];
} SHA256_CTX;

static const uint32_t k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

void sha256_transform(SHA256_CTX *ctx, const uint8_t data[]) {
    uint32_t a,b,c,d,e,f,g,h,i,j,t1,t2,m[64];
    for (i=0,j=0;i<16;i++,j+=4)
        m[i] = (data[j] << 24) | (data[j+1] << 16) | (data[j+2] << 8) | (data[j+3]);
    for (;i<64;i++)
        m[i] = SIG1(m[i-2]) + m[i-7] + SIG0(m[i-15]) + m[i-16];

    a=ctx->state[0]; b=ctx->state[1]; c=ctx->state[2]; d=ctx->state[3];
    e=ctx->state[4]; f=ctx->state[5]; g=ctx->state[6]; h=ctx->state[7];

    for(i=0;i<64;i++){
        t1=h+EP1(e)+CH(e,f,g)+k[i]+m[i];
        t2=EP0(a)+MAJ(a,b,c);
        h=g; g=f; f=e; e=d+t1;
        d=c; c=b; b=a; a=t1+t2;
    }

    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=d;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
}

void sha256_init(SHA256_CTX *ctx){
    ctx->datalen=0; ctx->bitlen=0;
    ctx->state[0]=0x6a09e667; ctx->state[1]=0xbb67ae85;
    ctx->state[2]=0x3c6ef372; ctx->state[3]=0xa54ff53a;
    ctx->state[4]=0x510e527f; ctx->state[5]=0x9b05688c;
    ctx->state[6]=0x1f83d9ab; ctx->state[7]=0x5be0cd19;
}

void sha256_update(SHA256_CTX *ctx, const uint8_t data[], size_t len){
    for(size_t i=0;i<len;i++){
        ctx->data[ctx->datalen]=data[i];
        ctx->datalen++;
        if(ctx->datalen==64){
            sha256_transform(ctx,ctx->data);
            ctx->bitlen+=512;
            ctx->datalen=0;
        }
    }
}

void sha256_final(SHA256_CTX *ctx, uint8_t hash[]){
    uint32_t i=ctx->datalen;
    // Pad whatever data is left in the buffer
    if(ctx->datalen<56){
        ctx->data[i++]=0x80;
        while(i<56) ctx->data[i++]=0x00;
    } else {
        ctx->data[i++]=0x80;
        while(i<64) ctx->data[i++]=0x00;
        sha256_transform(ctx,ctx->data);
        memset(ctx->data,0,56);
    }
    ctx->bitlen+=ctx->datalen*8;
    ctx->data[63]=ctx->bitlen;
    ctx->data[62]=ctx->bitlen>>8;
    ctx->data[61]=ctx->bitlen>>16;
    ctx->data[60]=ctx->bitlen>>24;
    ctx->data[59]=ctx->bitlen>>32;
    ctx->data[58]=ctx->bitlen>>40;
    ctx->data[57]=ctx->bitlen>>48;
    ctx->data[56]=ctx->bitlen>>56;
    sha256_transform(ctx,ctx->data);
    for(i=0;i<4;i++){
        for(int j=0;j<8;j++){
            hash[i+j*4]=(ctx->state[j]>>(24-i*8))&0x000000ff;
        }
    }
}

void sha256_str(char* input, char* output){
    SHA256_CTX ctx;
    uint8_t hash[32];
    sha256_init(&ctx);
    sha256_update(&ctx,(uint8_t*)input,strlen(input));
    sha256_final(&ctx,hash);
    for(int i=0;i<32;i++)
        sprintf(output + i*2,"%02x",hash[i]);
    output[64]=0;
}

// ---------------- Blockchain ----------------
#define DATA_SIZE 256
#define HASH_SIZE 65
#define TRANSACTION_SIZE 128

typedef struct Block{
    int index;
    char timestamp[100];
    char data[DATA_SIZE];
    char prevHash[HASH_SIZE];
    char hash[HASH_SIZE];
    struct Block* next;
} Block;

Block* createBlock(int index,char* data,char* prevHash){
    Block* block=(Block*)malloc(sizeof(Block));
    block->index=index;
    strcpy(block->data,data);
    strcpy(block->prevHash,prevHash);
    time_t t=time(NULL);
    strcpy(block->timestamp,ctime(&t));
    char str[512];
    sprintf(str,"%d%s%s%s",block->index,block->timestamp,block->data,block->prevHash);
    sha256_str(str,block->hash);
    block->next=NULL;
    return block;
}

void addBlock(Block** head,char* data){
    if(*head==NULL){ *head=createBlock(1,data,"0"); return; }
    Block* temp=*head;
    while(temp->next!=NULL) temp=temp->next;
    temp->next=createBlock(temp->index+1,data,temp->hash);
}

void addTransaction(Block* block,char* transaction){
    if(strlen(block->data)+strlen(transaction)+2<DATA_SIZE){
        if(strlen(block->data)>0) strcat(block->data,"; ");
        strcat(block->data,transaction);
        char str[512];
        sprintf(str,"%d%s%s%s",block->index,block->timestamp,block->data,block->prevHash);
        sha256_str(str,block->hash);
    } else { printf("Transaction exceeds block data limit!\n"); }
}

void displayBlock(Block* block){
    if(block==NULL) return;
    printf("--------------------------------------------------\n");
    printf("Index: %d\n",block->index);
    printf("Timestamp: %s",block->timestamp);
    printf("Data: %s\n",block->data);
    printf("Previous Hash: %s\n",block->prevHash);
    printf("Hash: %s\n",block->hash);
}

int isChainValid(Block* head){
    Block* temp=head;
    while(temp && temp->next){
        if(strcmp(temp->hash,temp->next->prevHash)!=0) return 0;
        temp=temp->next;
    }
    return 1;
}

void saveBlockchain(Block* head,const char* filename){
    FILE* fp=fopen(filename,"w");
    if(!fp){ perror("Error opening file"); return; }
    Block* temp=head;
    while(temp!=NULL){
        fprintf(fp,"%d\n%s\n%s\n%s\n%s\n",temp->index,temp->timestamp,temp->data,temp->prevHash,temp->hash);
        temp=temp->next;
    }
    fclose(fp);
    printf("Blockchain saved to %s\n",filename);
}

Block* loadBlockchain(const char* filename){
    FILE* fp=fopen(filename,"r");
    if(!fp){ perror("Error opening file"); return NULL; }
    Block *head=NULL,*last=NULL;
    while(!feof(fp)){
        Block* block=(Block*)malloc(sizeof(Block));
        if(fscanf(fp,"%d\n%[^\n]\n%[^\n]\n%[^\n]\n%[^\n]\n",
            &block->index,block->timestamp,block->data,block->prevHash,block->hash)!=5){
            free(block); break;
        }
        block->next=NULL;
        if(!head) head=block;
        else last->next=block;
        last=block;
    }
    fclose(fp);
    printf("Blockchain loaded from %s\n",filename);
    return head;
}

// ---------------- Main ----------------
int main(){
    Block* blockchain=NULL;
    int choice;
    char data[DATA_SIZE];
    char transaction[TRANSACTION_SIZE];

    do{
        printf("\n========= Simple Blockchain Menu =========\n");
        printf("1. Add new block\n");
        printf("2. Add transaction to last block\n");
        printf("3. Display blockchain\n");
        printf("4. Save blockchain to file\n");
        printf("5. Load blockchain from file\n");
        printf("6. Validate blockchain\n");
        printf("0. Exit\n");
        printf("Enter your choice: ");
        scanf("%d",&choice);
        getchar();

        Block* temp;
        switch(choice){
            case 1:
                printf("Enter block data: ");
                fgets(data,DATA_SIZE,stdin);
                data[strcspn(data,"\n")]=0;
                addBlock(&blockchain,data);
                break;
            case 2:
                if(blockchain==NULL){ printf("No blocks yet!\n"); break; }
                printf("Enter transaction: ");
                fgets(transaction,TRANSACTION_SIZE,stdin);
                transaction[strcspn(transaction,"\n")]=0;
                temp=blockchain;
                while(temp->next!=NULL) temp=temp->next;
                addTransaction(temp,transaction);
                break;
            case 3:
                temp=blockchain;
                if(temp==NULL){ printf("Blockchain is empty!\n"); break; }
                while(temp!=NULL){ displayBlock(temp); temp=temp->next; }
                break;
            case 4:
                saveBlockchain(blockchain,"blockchain.txt");
                break;
            case 5:
                blockchain=loadBlockchain("blockchain.txt");
                break;
            case 6:
                if(isChainValid(blockchain)) printf("Blockchain is valid.\n");
                else printf("Blockchain is NOT valid!\n");
                break;
            case 0:
                printf("Exiting...\n");
                break;
            default:
                printf("Invalid choice!\n");
        }
    }while(choice!=0);

    return 0;
}
