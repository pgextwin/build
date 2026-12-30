/* Return YYYYMMDD for a log timestamp prefix, or zero for an invalid date. */
int
statsinfo_log_date(const char *s)
{
	static const int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
	int date = 0, year, month, day, leap;

	if (!s)
		return 0;
	for (int i = 0; i < 8; i++)
	{
		if ((i == 4 || i == 6) && *s++ != '-')
			return 0;
		if (*s < '0' || *s > '9')
			return 0;
		date = date * 10 + (*s++ - '0');
	}
	year = date / 10000;
	month = date / 100 % 100;
	day = date % 100;
	if (!year || month < 1 || month > 12 || day < 1)
		return 0;
	leap = month == 2 && year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
	return day <= days[month - 1] + leap ? date : 0;
}
