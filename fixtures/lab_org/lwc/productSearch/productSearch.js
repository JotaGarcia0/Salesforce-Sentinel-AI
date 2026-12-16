import { LightningElement } from 'lwc';
import searchProducts from '@salesforce/apex/ProductSearchController.searchProducts';

export default class ProductSearch extends LightningElement {
    products = [];

    handleSearch(event) {
        searchProducts({ term: event.target.value }).then((rows) => {
            this.products = rows;
        });
    }
}
