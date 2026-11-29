// Example code for trying vulnerwise: imports one of the vulnerable packages.
import axios from "axios";

export const fetchStatus = (url) => axios.get(url).then((r) => r.status);
