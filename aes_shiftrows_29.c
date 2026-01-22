/*
 * Ders:        Bilgi Güvenliði ve Siber Güvenlik Temelleri
 * Proje No:    29 - AES ShiftRows ve InvShiftRows
 * Öðrenci:     Elife Nur Tosun
 * Öðrenci No:  24104008
 * Bölüm:       Biliþim Sistemleri ve Teknolojileri
 *
 * Açýklama:
 * - AES State 4x4 matrisini (column-major) kullanýr.
 * - ShiftRows ve InvShiftRows iþlemlerini uygular.
 * - Testler ve örnek çýktý üretir.
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <stdlib.h>
#include <time.h>

#define AES_BLOCK_SIZE 16

/* AES state: state[row][col], fakat bellekte 16 byte olarak tutacaðýz.
   AES standardýnda 16 byte -> state þu þekilde yerleþir (column-major):
   state[r][c] = in[r + 4*c]
*/

static void bytes_to_state(const uint8_t in[AES_BLOCK_SIZE], uint8_t state[4][4]) {
    for (int c = 0; c < 4; c++) {
        for (int r = 0; r < 4; r++) {
            state[r][c] = in[r + 4*c];
        }
    }
}

static void state_to_bytes(const uint8_t state[4][4], uint8_t out[AES_BLOCK_SIZE]) {
    for (int c = 0; c < 4; c++) {
        for (int r = 0; r < 4; r++) {
            out[r + 4*c] = state[r][c];
        }
    }
}

static void print_state(const uint8_t state[4][4], const char *title) {
    printf("%s\n", title);
    printf("  +----+----+----+----+\n");
    for (int r = 0; r < 4; r++) {
        printf("  |");
        for (int c = 0; c < 4; c++) {
            printf(" %02X |", state[r][c]);
        }
        printf("\n");
        printf("  +----+----+----+----+\n");
    }
}

static void rot_left_row(uint8_t state[4][4], int row, int shift) {
    uint8_t tmp[4];
    for (int c = 0; c < 4; c++) tmp[c] = state[row][c];
    for (int c = 0; c < 4; c++) state[row][c] = tmp[(c + shift) % 4];
}

static void rot_right_row(uint8_t state[4][4], int row, int shift) {
    uint8_t tmp[4];
    for (int c = 0; c < 4; c++) tmp[c] = state[row][c];
    for (int c = 0; c < 4; c++) state[row][c] = tmp[(c - shift + 4) % 4];
}

void aes_shiftrows(uint8_t state[4][4]) {
    /* Row 0: no shift */
    rot_left_row(state, 1, 1);
    rot_left_row(state, 2, 2);
    rot_left_row(state, 3, 3);
}

void aes_inv_shiftrows(uint8_t state[4][4]) {
    /* Row 0: no shift */
    rot_right_row(state, 1, 1);
    rot_right_row(state, 2, 2);
    rot_right_row(state, 3, 3);
}

static void print_bytes(const uint8_t b[AES_BLOCK_SIZE], const char *title) {
    printf("%s", title);
    for (int i = 0; i < AES_BLOCK_SIZE; i++) {
        printf("%02X", b[i]);
        if (i != AES_BLOCK_SIZE - 1) printf(" ");
    }
    printf("\n");
}

/* 32 hex char (veya araya boþluk koyulmuþ) -> 16 byte parse */
static int hexval(int ch) {
    if ('0' <= ch && ch <= '9') return ch - '0';
    if ('a' <= ch && ch <= 'f') return 10 + (ch - 'a');
    if ('A' <= ch && ch <= 'F') return 10 + (ch - 'A');
    return -1;
}

static int parse_hex_16bytes(const char *s, uint8_t out[16]) {
    int nibbles[32];
    int count = 0;

    for (const char *p = s; *p; p++) {
        if (isspace((unsigned char)*p)) continue;
        int v = hexval((unsigned char)*p);
        if (v < 0) return 0;
        if (count >= 32) return 0;
        nibbles[count++] = v;
    }
    if (count != 32) return 0;

    for (int i = 0; i < 16; i++) {
        out[i] = (uint8_t)((nibbles[2*i] << 4) | nibbles[2*i + 1]);
    }
    return 1;
}

static int bytes_equal(const uint8_t a[16], const uint8_t b[16]) {
    return memcmp(a, b, 16) == 0;
}

static void rand_bytes(uint8_t b[16]) {
    for (int i = 0; i < 16; i++) b[i] = (uint8_t)(rand() & 0xFF);
}

/*
   AES standardý olan FIPS-197 dokümanýndaki resmi test verilerini kullanarak
   kodun doðruluðunu kontrol ediyoruz.

   Girdi (bytes):
   63 CA B7 04  09 53 D0 51  CD 60 E0 E7  BA 70 E1 8C

   ShiftRows sonrasý (bytes):
   63 53 E0 8C  09 60 E1 04  CD 70 B7 51  BA CA D0 E7
*/
static int self_test_known_vector(void) {
    const uint8_t in[16] = {
        0x63,0xCA,0xB7,0x04, 0x09,0x53,0xD0,0x51,
        0xCD,0x60,0xE0,0xE7, 0xBA,0x70,0xE1,0x8C
    };
    const uint8_t expected[16] = {
        0x63,0x53,0xE0,0x8C, 0x09,0x60,0xE1,0x04,
        0xCD,0x70,0xB7,0x51, 0xBA,0xCA,0xD0,0xE7
    };

    uint8_t st[4][4];
    uint8_t out[16];

    bytes_to_state(in, st);
    aes_shiftrows(st);
    state_to_bytes(st, out);

    if (!bytes_equal(out, expected)) {
        printf("[HATA] Known-vector testi basarisiz!\n");
        print_bytes(in,       "Girdi (bytes):          ");
        print_bytes(out,      "ShiftRows sonucu:       ");
        print_bytes(expected, "Beklenen (ShiftRows):   ");
        return 0;
    }

    /* inverse testi: geri dönebiliyor mu? */
    aes_inv_shiftrows(st);
    state_to_bytes(st, out);
    if (!bytes_equal(out, in)) {
        printf("[HATA] InvShiftRows geri döndürme testi basarisiz!\n");
        return 0;
    }

    printf("[OK] Known-vector testi basarili.\n");
    return 1;
}

static int self_test_random(int rounds) {
    for (int i = 0; i < rounds; i++) {
        uint8_t in[16], back[16];
        uint8_t st[4][4];

        rand_bytes(in);
        bytes_to_state(in, st);

        aes_shiftrows(st);
        aes_inv_shiftrows(st);

        state_to_bytes(st, back);
        if (!bytes_equal(in, back)) {
            printf("[HATA] Random test #%d basarisiz!\n", i + 1);
            print_bytes(in,   "Orijinal: ");
            print_bytes(back, "Geri donus:");
            return 0;
        }
    }
    printf("[OK] Random testleri basarili. (adet=%d)\n", rounds);
    return 1;
}

static void demo_with_user_input(void) {
    char line[512];
    uint8_t in[16], after[16], back[16];
    uint8_t st[4][4];

    printf("\n--- KULLANICI GIRDISI DEMO ---\n");
    printf("16 byte (32 hex karakter) girin.\n");
    printf("Ornek: 00112233445566778899aabbccddeeff\n");
    printf("> ");

    if (!fgets(line, sizeof(line), stdin)) {
        printf("Girdi okunamadi.\n");
        return;
    }

    if (!parse_hex_16bytes(line, in)) {
        printf("Gecersiz hex! 32 hex karakter girmelisin (araya bosluk koyabilirsin).\n");
        return;
    }

    bytes_to_state(in, st);
    print_state(st, "\nState (Girdi):");

    aes_shiftrows(st);
    print_state(st, "\nState (ShiftRows Sonrasi):");
    state_to_bytes(st, after);

    aes_inv_shiftrows(st);
    print_state(st, "\nState (InvShiftRows Sonrasi - Geri Donus):");
    state_to_bytes(st, back);

    printf("\nByte dizileri:\n");
    print_bytes(in,    "Girdi:                 ");
    print_bytes(after, "ShiftRows cikti:       ");
    print_bytes(back,  "InvShiftRows (geri):   ");

    if (bytes_equal(in, back)) printf("\n[OK] Geri donus dogru (orijinale esit).\n");
    else                       printf("\n[HATA] Geri donus yanlis!\n");
}

int main(void) {
    srand((unsigned)time(NULL));

    printf("============================================\n");
    printf("Ders:        Bilgi Guvenligi ve Siber Guvenlik Temelleri\n");
    printf("Proje No:    29 - AES ShiftRows ve InvShiftRows\n");
    printf("Ogrenci:     Elife Nur Tosun\n");
    printf("Ogrenci No:  24104008\n");
    printf("Bolum:       Bilisim Sistemleri ve Teknolojileri\n");
    printf("============================================\n\n");

    /* Zorunlu: test ve cikti */
    if (!self_test_known_vector()) return 1;
    if (!self_test_random(2000))   return 1;

    /* Kullanici ile demo */
    demo_with_user_input();

    return 0;
}

