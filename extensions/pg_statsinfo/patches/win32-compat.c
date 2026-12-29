/* Minimal strptime for MSVC (supports the formats pg_statsinfo uses). */
#include <time.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

char *
strptime(const char *buf, const char *fmt, struct tm *tm)
{
	while (*fmt)
	{
		if (*fmt == '%')
		{
			fmt++;
			if (*fmt == 'Y')
			{
				char *end;
				long v = strtol(buf, &end, 10);
				if (end == buf)
					return NULL;
				tm->tm_year = (int) v - 1900;
				buf = end;
			}
			else if (*fmt == 'm' || *fmt == 'd' || *fmt == 'H' ||
					 *fmt == 'M' || *fmt == 'S')
			{
				char *end;
				long v = strtol(buf, &end, 10);
				if (end == buf)
					return NULL;
				if (*fmt == 'm')
					tm->tm_mon = (int) v - 1;
				else if (*fmt == 'd')
					tm->tm_mday = (int) v;
				else if (*fmt == 'H')
					tm->tm_hour = (int) v;
				else if (*fmt == 'M')
					tm->tm_min = (int) v;
				else
					tm->tm_sec = (int) v;
				buf = end;
			}
			else if (*fmt == '%')
			{
				if (*buf != '%')
					return NULL;
				buf++;
			}
			else
			{
				return NULL;
			}
			fmt++;
		}
		else if (isspace((unsigned char) *fmt))
		{
			while (isspace((unsigned char) *buf))
				buf++;
			fmt++;
		}
		else
		{
			if (*buf != *fmt)
				return NULL;
			buf++;
			fmt++;
		}
	}
	return (char *) buf;
}

#include <io.h>
extern int pg_pwrite(int fd, const void *buf, size_t size, long offset);
int
pwrite(int fd, const void *buf, size_t size, long offset)
{
	return pg_pwrite(fd, buf, size, offset);
}
