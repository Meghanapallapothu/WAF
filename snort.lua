-- Snort 3.0 Configuration File
HOME_NET = '127.0.0.1'
EXTERNAL_NET = 'any'

--Application Inspetors
inspectors = {
	http_inspect= {
		enable = true,
		ports = "3232"
	}
}

--Detection engine configurestion
file_id = { rules_file = './rules/snort.rules'}

--IPS mode 
ips = {
	mode = "inline"
}

--Output configuration
outputs = {
	{
		file = {
			filename = "./logs/snort_alerts.json",
			format = "json"
		}
	},
	{
		unified2  = {
			filename = "./logs/snort_alerts.u2",
			limit=128
		}
	}
}

--Log directory 
log = {
	logdir = "./logs"
}
