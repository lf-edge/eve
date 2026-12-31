/*
 * Host tests for grub/eve_verity.h: the descriptor offset against the formula
 * the verity initrd uses (pkg/verity-initrd/init), the descriptor parser
 * against a case table, and a mutation run that checks the parser stays
 * inside the 4096-byte block.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <grub/eve_verity.h>

static int fails;

#define CHECK(cond, ...) \
  do { if (!(cond)) { fails++; printf ("FAIL %s:%d: ", __FILE__, __LINE__); \
		      printf (__VA_ARGS__); printf ("\n"); } } while (0)

/* The initrd: DOFF=$(( ( (BYTES + BLK - 1) / BLK * BLK + MIB - 1) / MIB * MIB )) */
static grub_uint64_t
initrd_offset (grub_uint64_t bytes)
{
  const grub_uint64_t blk = 4096, mib = 1048576;

  return ((bytes + blk - 1) / blk * blk + mib - 1) / mib * mib;
}

static void
test_offset (void)
{
  static const grub_uint64_t v[] = {
    0, 1, 4095, 4096, 4097, 1048575, 1048576, 1048577, 260343942, 274070738,
    2147483647ULL, 2147483648ULL, 2083059139ULL, 4294967295ULL, 4294967296ULL,
    (1ULL << 40) + 5, (1ULL << 62) + 1,
  };
  size_t i;
  grub_uint64_t off = 0, x = 88172645463325252ULL;
  int n;

  for (i = 0; i < sizeof v / sizeof v[0]; i++)
    {
      CHECK (eve_verity_offset (v[i], &off) == 0, "offset %llu rejected",
	     (unsigned long long) v[i]);
      CHECK (off == initrd_offset (v[i]), "offset %llu: %llu, initrd %llu",
	     (unsigned long long) v[i], (unsigned long long) off,
	     (unsigned long long) initrd_offset (v[i]));
      CHECK (off % EVE_VERITY_AREA_ALIGN == 0 && off >= v[i]
	     && off - v[i] < EVE_VERITY_AREA_ALIGN, "offset %llu not the next MiB",
	     (unsigned long long) v[i]);
    }
  for (n = 0; n < 100000; n++)
    {
      x ^= x << 13; x ^= x >> 7; x ^= x << 17;
      grub_uint64_t b = x >> (n % 40);
      CHECK (eve_verity_offset (b, &off) == 0 && off == initrd_offset (b),
	     "random offset %llu", (unsigned long long) b);
    }
  /* the largest value that fits, and the first that does not */
  CHECK (eve_verity_offset (~0ULL - (EVE_VERITY_AREA_ALIGN - 1), &off) == 0,
	 "largest fitting value rejected");
  CHECK (eve_verity_offset (~0ULL - (EVE_VERITY_AREA_ALIGN - 1) + 1, &off) == -1,
	 "overflowing value accepted");
  CHECK (eve_verity_offset (~0ULL, &off) == -1, "2^64-1 accepted");
}

static void
mkblock (grub_uint8_t *b, const char *text)
{
  memset (b, 0, EVE_VERITY_BLOCK);
  memcpy (b, text, strlen (text));
}

#define H64 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define HDR "EVE-VERITY-1\n"
#define TAIL "salt=" H64 "\nhash_offset=2097152\ndata_blocks=74\n"

static void
parse_case (const char *name, const char *text, int want, const char *hash,
	    grub_uint64_t sig)
{
  grub_uint8_t b[EVE_VERITY_BLOCK];
  char h[EVE_VERITY_HASH_MAX + 1] = "unset";
  grub_uint64_t s = 999;
  int r;

  mkblock (b, text);
  r = eve_verity_parse (b, h, &s);
  CHECK (r == want, "%s: returned %d, want %d", name, r, want);
  if (want == 0)
    {
      CHECK (strcmp (h, hash) == 0, "%s: root_hash %s, want %s", name, h, hash);
      CHECK (s == sig, "%s: sig_len %llu, want %llu", name,
	     (unsigned long long) s, (unsigned long long) sig);
    }
}

static void
test_parse (void)
{
  grub_uint8_t b[EVE_VERITY_BLOCK];

  mkblock (b, HDR "root_hash=" H64 "\n" TAIL "sig_len=0\nend\n");
  CHECK (eve_verity_is_descriptor (b), "magic not recognised");
  mkblock (b, "EVE-VERITY-2\n");
  CHECK (!eve_verity_is_descriptor (b), "wrong version accepted");
  mkblock (b, "EVE-VERITY-1");
  CHECK (!eve_verity_is_descriptor (b), "magic without newline accepted");
  memset (b, 0, sizeof b);
  CHECK (!eve_verity_is_descriptor (b), "zero block accepted");

  parse_case ("unsigned", HDR "root_hash=" H64 "\n" TAIL "sig_len=0\nend\n", 0, H64, 0);
  parse_case ("signed", HDR "root_hash=" H64 "\n" TAIL "sig_len=446\nend\n", 0, H64, 446);
  parse_case ("order", HDR "sig_len=7\n" TAIL "root_hash=" H64 "\nend\n", 0, H64, 7);
  parse_case ("no end line", HDR "root_hash=" H64 "\nsig_len=3\n", 0, H64, 3);
  parse_case ("stops at end", HDR "root_hash=" H64 "\nsig_len=3\nend\nsig_len=9\n", 0, H64, 3);
  parse_case ("first root_hash wins", HDR "root_hash=aa\nroot_hash=bb\nsig_len=1\nend\n", 0, "aa", 1);
  parse_case ("sha512 length", HDR "root_hash=" H64 H64 "\nsig_len=0\nend\n", 0, H64 H64, 0);
  parse_case ("no root_hash", HDR TAIL "sig_len=0\nend\n", -1, "", 0);
  parse_case ("no sig_len", HDR "root_hash=" H64 "\n" TAIL "end\n", -1, "", 0);
  parse_case ("empty root_hash", HDR "root_hash=\nsig_len=0\nend\n", -1, "", 0);
  parse_case ("empty sig_len", HDR "root_hash=aa\nsig_len=\nend\n", -1, "", 0);
  parse_case ("uppercase hash", HDR "root_hash=AB\nsig_len=0\nend\n", -1, "", 0);
  parse_case ("non-hex hash", HDR "root_hash=zz\nsig_len=0\nend\n", -1, "", 0);
  parse_case ("non-digit sig_len", HDR "root_hash=aa\nsig_len=1x\nend\n", -1, "", 0);
  parse_case ("negative sig_len", HDR "root_hash=aa\nsig_len=-1\nend\n", -1, "", 0);
  parse_case ("sig_len after end", HDR "root_hash=aa\nend\nsig_len=0\n", -1, "", 0);
  parse_case ("root_hash after end", HDR "sig_len=0\nend\nroot_hash=aa\n", -1, "", 0);
  parse_case ("NUL ends the text", HDR "root_hash=aa\n", -1, "", 0);
  parse_case ("unterminated line", HDR "root_hash=aa\nsig_len=0", -1, "", 0);
  parse_case ("prefix only", HDR "root_hashaa\nsig_len=0\nend\n", -1, "", 0);

  {
    char text[600];
    int i;

    strcpy (text, HDR "root_hash=");
    for (i = 0; i < EVE_VERITY_HASH_MAX + 1; i++)
      strcat (text, "a");
    strcat (text, "\nsig_len=0\nend\n");
    parse_case ("hash too long", text, -1, "", 0);
    strcpy (text, HDR "root_hash=aa\nsig_len=1234567890123456789\nend\n");
    parse_case ("sig_len too long", text, -1, "", 0);
    strcpy (text, HDR "root_hash=aa\nsig_len=123456789012345678\nend\n");
    parse_case ("sig_len 18 digits", text, 0, "aa", 123456789012345678ULL);
  }

  /* text running to the last byte of the block, with no NUL after it */
  memset (b, 'x', sizeof b);
  memcpy (b, HDR, EVE_VERITY_MAGIC_LEN);
  {
    char h[EVE_VERITY_HASH_MAX + 1];
    grub_uint64_t s;

    CHECK (eve_verity_parse (b, h, &s) == -1, "full block of x parsed");
  }
}

/* Mutations of a canonical block: any outcome is fine, reading outside the
   block or overflowing the hash buffer is not (ASan and UBSan catch both). */
static void
test_mutate (void)
{
  grub_uint8_t *b = malloc (EVE_VERITY_BLOCK);
  char *h = malloc (EVE_VERITY_HASH_MAX + 1);
  grub_uint64_t s, x = 1234567;
  int n, k, ok = 0;

  for (n = 0; n < FUZZ_ITERS; n++)
    {
      mkblock (b, HDR "root_hash=" H64 "\n" TAIL "sig_len=446\nend\n");
      x ^= x << 13; x ^= x >> 7; x ^= x << 17;
      for (k = 0; k < 1 + (int) (x % 6); k++)
	{
	  x ^= x << 13; x ^= x >> 7; x ^= x << 17;
	  int pos = (x >> 8) % (x & 1 ? 240 : EVE_VERITY_BLOCK);
	  b[pos] = (grub_uint8_t) (x >> 32);
	}
      if (eve_verity_parse (b, h, &s) == 0)
	{
	  ok++;
	  CHECK (strlen (h) <= EVE_VERITY_HASH_MAX, "hash overran");
	}
    }
  CHECK (ok > 0, "no mutation parsed");
  free (b);
  free (h);
}

int
main (void)
{
  test_offset ();
  test_parse ();
  test_mutate ();
  if (fails)
    {
      printf ("%d failed\n", fails);
      return 1;
    }
  printf ("ok\n");
  return 0;
}
